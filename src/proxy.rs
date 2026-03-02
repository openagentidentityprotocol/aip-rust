// proxy.rs - Core proxy engine
//
// This is the heart of AIP: a Man-in-the-Middle that sits between the
// MCP client (an AI agent) and the MCP server subprocess.
//
//  stdin              subproc stdin
//  ─────► handleUpstream ───────►
//
//  stdout             subproc stdout
//  ◄───── handleDownstream ◄─────
//
// Upstream:   Intercept tool/call requests. Apply policy. Forward or block.
// Downstream: Scan responses for sensitive data (DLP). Redact. Forward.

use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::audit::{self, Logger as AuditLogger};
use crate::dlp::Scanner as DlpScanner;
use crate::policy::{Action, Engine};
use crate::protocol::{Request, Response};
use crate::ui::Prompter;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct Config {
    pub target: String,
    pub verbose: bool,
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

pub struct Proxy {
    config: Config,
    engine: Arc<Engine>,
    audit: Arc<AuditLogger>,
    dlp: Option<Arc<DlpScanner>>,
    prompter: Arc<Prompter>,
    /// Mutex protecting concurrent writes to stdout (downstream + error responses)
    stdout_lock: Arc<Mutex<tokio::io::Stdout>>,
}

impl Proxy {
    pub fn new(
        config: Config,
        engine: Arc<Engine>,
        audit: Arc<AuditLogger>,
        dlp: Option<Arc<DlpScanner>>,
        prompter: Arc<Prompter>,
    ) -> Self {
        Self {
            config,
            engine,
            audit,
            dlp,
            prompter,
            stdout_lock: Arc::new(Mutex::new(tokio::io::stdout())),
        }
    }

    /// Spawn the subprocess and run both IO loops. Returns the subprocess exit code.
    pub async fn run(self: Arc<Self>) -> i32 {
        let parts: Vec<&str> = self.config.target.split_whitespace().collect();
        if parts.is_empty() {
            eprintln!("[aip-proxy] ERROR: empty target command");
            return 1;
        }

        let mut cmd = Command::new(parts[0]);
        if parts.len() > 1 {
            cmd.args(&parts[1..]);
        }

        // Pipe stdin/stdout; inherit stderr so subprocess error output is visible
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[aip-proxy] ERROR: failed to spawn subprocess: {}", e);
                return 1;
            }
        };

        let pid = child.id().unwrap_or(0);
        eprintln!("[aip-proxy] Started subprocess PID {}: {}", pid, self.config.target);

        let sub_stdin = child.stdin.take().unwrap();
        let sub_stdout = child.stdout.take().unwrap();

        // sub_stdin is written by the upstream handler; wrap it in an Arc<Mutex>
        // so the upstream handler owns it exclusively (no sharing needed, but
        // the async closure capture requires it).
        let sub_stdin = Arc::new(Mutex::new(sub_stdin));

        // Spawn both IO tasks concurrently
        let upstream_handle = {
            let proxy = Arc::clone(&self);
            let sub_stdin = Arc::clone(&sub_stdin);
            tokio::spawn(async move {
                proxy.handle_upstream(sub_stdin).await;
            })
        };

        let downstream_handle = {
            let proxy = Arc::clone(&self);
            tokio::spawn(async move {
                proxy.handle_downstream(sub_stdout).await;
            })
        };

        // Wait for the subprocess to exit; this is the natural termination signal
        let exit_code = match child.wait().await {
            Ok(status) => status.code().unwrap_or(0),
            Err(e) => {
                eprintln!("[aip-proxy] Subprocess wait error: {}", e);
                1
            }
        };

        // Abort IO tasks after subprocess exits (they may be blocking on reads)
        upstream_handle.abort();
        downstream_handle.abort();

        exit_code
    }

    // -----------------------------------------------------------------------
    // Downstream handler  (subprocess stdout -> our stdout)
    // -----------------------------------------------------------------------

    async fn handle_downstream(&self, sub_stdout: ChildStdout) {
        let mut reader = BufReader::new(sub_stdout);
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break, // EOF
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[aip-proxy] Downstream read error: {}", e);
                    break;
                }
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if self.config.verbose {
                eprintln!("[aip-proxy] <- [downstream] {}", trimmed);
            }

            // Non-JSON output (e.g. subprocess log lines) should go to stderr
            if !trimmed.starts_with('{') {
                eprintln!("[subprocess] {}", trimmed);
                continue;
            }

            // Apply DLP if enabled
            let output: Vec<u8> = if let Some(dlp) = &self.dlp {
                if dlp.is_enabled() {
                    self.apply_dlp(line.as_bytes(), dlp).await
                } else {
                    line.as_bytes().to_vec()
                }
            } else {
                line.as_bytes().to_vec()
            };

            if let Err(e) = self.write_stdout(&output).await {
                eprintln!("[aip-proxy] Downstream write error: {}", e);
                break;
            }
        }
    }

    async fn apply_dlp(&self, line: &[u8], dlp: &DlpScanner) -> Vec<u8> {
        // Try to parse as a JSON-RPC response with content array
        let Ok(text) = std::str::from_utf8(line) else {
            return line.to_vec();
        };

        let Ok(mut msg) = serde_json::from_str::<serde_json::Map<String, Value>>(text) else {
            return line.to_vec();
        };

        let Some(result_raw) = msg.get("result").cloned() else {
            return line.to_vec();
        };

        // Attempt to find a content array in the result
        let Ok(mut result_obj) = serde_json::from_value::<serde_json::Map<String, Value>>(result_raw.clone()) else {
            // Fallback: full-string scan
            return self.apply_dlp_full_scan(line, dlp);
        };

        let Some(content_val) = result_obj.get("content").cloned() else {
            return self.apply_dlp_full_scan(line, dlp);
        };

        let Ok(mut content_items) =
            serde_json::from_value::<Vec<serde_json::Map<String, Value>>>(content_val)
        else {
            return self.apply_dlp_full_scan(line, dlp);
        };

        if content_items.is_empty() {
            return self.apply_dlp_full_scan(line, dlp);
        }

        let mut any_redacted = false;
        for item in &mut content_items {
            if let Some(Value::String(text)) = item.get("text").cloned() {
                let (redacted, events) = dlp.redact(&text);
                if !events.is_empty() {
                    any_redacted = true;
                    item.insert("text".into(), Value::String(redacted));
                    for ev in &events {
                        eprintln!(
                            "[aip-proxy] DLP_TRIGGERED: rule '{}' matched {} time(s)",
                            ev.rule_name, ev.match_count
                        );
                        self.audit.log_dlp_event(&ev.rule_name, ev.match_count);
                    }
                }
            }
        }

        if !any_redacted {
            return line.to_vec();
        }

        // Reconstruct
        result_obj.insert(
            "content".into(),
            serde_json::to_value(content_items).unwrap_or(result_raw),
        );
        msg.insert(
            "result".into(),
            serde_json::to_value(result_obj).unwrap_or_default(),
        );

        let mut out = serde_json::to_vec(&msg).unwrap_or_else(|_| line.to_vec());
        out.push(b'\n');
        out
    }

    fn apply_dlp_full_scan(&self, line: &[u8], dlp: &DlpScanner) -> Vec<u8> {
        let text = String::from_utf8_lossy(line);
        let (redacted, events) = dlp.redact(&text);
        if events.is_empty() {
            return line.to_vec();
        }
        for ev in &events {
            eprintln!(
                "[aip-proxy] DLP_TRIGGERED (full-scan): rule '{}' matched {} time(s)",
                ev.rule_name, ev.match_count
            );
            self.audit.log_dlp_event(&ev.rule_name, ev.match_count);
        }
        let mut out = redacted.into_bytes();
        if out.last() != Some(&b'\n') {
            out.push(b'\n');
        }
        out
    }

    // -----------------------------------------------------------------------
    // Upstream handler  (our stdin -> subprocess stdin)
    // -----------------------------------------------------------------------

    async fn handle_upstream(&self, sub_stdin: Arc<Mutex<ChildStdin>>) {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break, // stdin closed (client disconnected)
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[aip-proxy] Upstream read error: {}", e);
                    break;
                }
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            // Parse the JSON-RPC request
            let req: Request = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(e) => {
                    // Non-parseable input; log a warning and pass through
                    eprintln!("[aip-proxy] Warning: failed to parse message: {}", e);
                    let mut stdin = sub_stdin.lock().await;
                    let _ = stdin.write_all(line.as_bytes()).await;
                    continue;
                }
            };

            if self.config.verbose {
                eprintln!("[aip-proxy] -> [upstream] method={}", req.method);
            }

            // --- Method-level check ----------------------------------------
            let method_decision = self.engine.is_method_allowed(&req.method);
            if !method_decision.allowed {
                eprintln!(
                    "[aip-proxy] BLOCKED_METHOD: '{}' - {}",
                    req.method, method_decision.reason
                );
                self.audit.log_method_block(&req.method, &method_decision.reason);
                let resp = Response::method_not_allowed(req.id.clone(), &req.method);
                if let Ok(wire) = resp.to_wire() {
                    let _ = self.write_stdout(&wire).await;
                }
                continue;
            }

            // --- Tool-call check -------------------------------------------
            if req.is_tool_call() {
                let tool_name = match req.get_tool_name() {
                    Some(n) => n,
                    None => {
                        eprintln!("[aip-proxy] Warning: tools/call with no name field");
                        let mut stdin = sub_stdin.lock().await;
                        let _ = stdin.write_all(line.as_bytes()).await;
                        continue;
                    }
                };

                let args = req.get_tool_args();
                eprintln!("[aip-proxy] Tool call intercepted: {}", tool_name);

                let decision = self.engine.is_allowed(&tool_name, &args);

                // Redact args for audit logging
                let log_args = if let Some(dlp) = &self.dlp {
                    let (redacted, events) = dlp.redact_map(&args);
                    for ev in &events {
                        eprintln!(
                            "[aip-proxy] DLP_TRIGGERED (args): rule '{}' matched {} time(s)",
                            ev.rule_name, ev.match_count
                        );
                    }
                    redacted
                } else {
                    args.clone()
                };

                // --- Handle ASK action -------------------------------------
                if decision.action == Action::Ask {
                    eprintln!(
                        "[aip-proxy] ASK: Requesting user approval for tool '{}'...",
                        tool_name
                    );
                    let approved = self.prompter.ask(&tool_name, &args);

                    if approved {
                        eprintln!("[aip-proxy] ASK_APPROVED: user approved '{}'", tool_name);
                        self.audit.log_tool_call(
                            &tool_name,
                            &log_args,
                            &audit::Decision::Allow,
                            false,
                            None,
                            None,
                        );
                        // Fall through to forward
                    } else {
                        eprintln!("[aip-proxy] ASK_DENIED: user denied '{}'", tool_name);
                        self.audit.log_tool_call(
                            &tool_name,
                            &log_args,
                            &audit::Decision::Block,
                            true,
                            None,
                            None,
                        );
                        let resp = Response::user_denied(req.id.clone(), &tool_name);
                        if let Ok(wire) = resp.to_wire() {
                            let _ = self.write_stdout(&wire).await;
                        }
                        continue;
                    }
                } else {
                    // --- Standard policy decision --------------------------
                    let audit_decision = match (decision.violation_detected, decision.allowed) {
                        (false, _) => audit::Decision::Allow,
                        (true, true) => audit::Decision::AllowMonitor,
                        (true, false) => audit::Decision::Block,
                    };

                    self.audit.log_tool_call(
                        &tool_name,
                        &log_args,
                        &audit_decision,
                        decision.violation_detected,
                        decision.failed_arg.as_deref(),
                        decision.failed_rule.as_deref(),
                    );

                    if !decision.allowed {
                        // Rate limit
                        if decision.action == Action::RateLimited {
                            eprintln!("[aip-proxy] RATE_LIMITED: '{}'", tool_name);
                            let resp = Response::rate_limited(req.id.clone(), &tool_name);
                            if let Ok(wire) = resp.to_wire() {
                                let _ = self.write_stdout(&wire).await;
                            }
                            continue;
                        }
                        // Protected path
                        if decision.action == Action::ProtectedPath {
                            let path = decision.protected_path.as_deref().unwrap_or("");
                            eprintln!(
                                "[aip-proxy] BLOCKED_PROTECTED_PATH: '{}' -> '{}'",
                                tool_name, path
                            );
                            self.audit.log_protected_path_block(&tool_name, path, &log_args);
                            let resp = Response::protected_path(req.id.clone(), &tool_name, path);
                            if let Ok(wire) = resp.to_wire() {
                                let _ = self.write_stdout(&wire).await;
                            }
                            continue;
                        }
                        // Argument violation
                        if let Some(ref failed_arg) = decision.failed_arg {
                            eprintln!(
                                "[aip-proxy] BLOCKED: '{}' arg '{}' failed rule '{}'",
                                tool_name,
                                failed_arg,
                                decision.failed_rule.as_deref().unwrap_or("")
                            );
                            let resp = Response::argument_violation(
                                req.id.clone(),
                                &tool_name,
                                failed_arg,
                                decision.failed_rule.as_deref().unwrap_or(""),
                            );
                            if let Ok(wire) = resp.to_wire() {
                                let _ = self.write_stdout(&wire).await;
                            }
                        } else {
                            // Generic forbidden
                            eprintln!("[aip-proxy] BLOCKED: '{}' not allowed by policy", tool_name);
                            let resp = Response::forbidden(req.id.clone(), &tool_name);
                            if let Ok(wire) = resp.to_wire() {
                                let _ = self.write_stdout(&wire).await;
                            }
                        }
                        continue;
                    }

                    if decision.violation_detected {
                        eprintln!(
                            "[aip-proxy] ALLOW_MONITOR (dry-run): '{}' would be blocked: {}",
                            tool_name, decision.reason
                        );
                    } else {
                        eprintln!("[aip-proxy] ALLOWED: '{}'", tool_name);
                    }
                }
            }

            // Forward the original message to the subprocess
            let mut stdin = sub_stdin.lock().await;
            if let Err(e) = stdin.write_all(line.as_bytes()).await {
                eprintln!("[aip-proxy] Upstream write error: {}", e);
                break;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    async fn write_stdout(&self, data: &[u8]) -> Result<()> {
        let mut stdout = self.stdout_lock.lock().await;
        stdout.write_all(data).await?;
        stdout.flush().await?;
        Ok(())
    }
}
