// main.rs - AIP Agent Identity Protocol Proxy
//
// A policy enforcement proxy for MCP (Model Context Protocol) that intercepts
// tool calls and enforces security policies between AI agents and tool servers.
//
// Architecture:
//
//   MCP Client --> AIP Proxy --> MCP Server
//   (Agent)   <-- Policy Engine <-- (Subprocess)
//
// Features:
//   - Tool allowlist enforcement
//   - Argument validation with regex patterns
//   - Human-in-the-Loop approval (action: ask)
//   - DLP output scanning and redaction
//   - JSONL audit logging
//   - Monitor mode for testing policies without enforcement
//
// STREAM SAFETY (critical):
//   - stdout  --> JSON-RPC transport ONLY. Never log here.
//   - stderr  --> Operational logs (eprintln!, tracing)
//   - file    --> Audit JSONL (aip-audit.jsonl by default)

mod audit;
mod dlp;
mod identity;
mod policy;
mod protocol;
mod proxy;
mod ui;

use anyhow::{Context, Result};
use audit::PolicyMode;
use clap::Parser;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::signal::unix::{signal, SignalKind};

// ---------------------------------------------------------------------------
// CLI arguments
// ---------------------------------------------------------------------------

/// AIP - Agent Identity Protocol Proxy
///
/// A security proxy that enforces policies on MCP tool calls.
///
/// EXAMPLES:
///
///   # Wrap an MCP server with policy enforcement
///   aip --target "python mcp_server.py" --policy policy.yaml
///
///   # Monitor mode (logs violations but doesn't block)
///   aip --target "npx @mcp/server" --policy monitor.yaml --verbose
///
///   # Generate Cursor IDE configuration
///   aip --generate-cursor-config --policy policy.yaml --target "docker run mcp/server"
#[derive(Parser, Debug)]
#[command(name = "aip", version, author)]
struct Args {
    /// Command to run as the MCP server subprocess.
    /// Example: "python server.py" or "npx @modelcontextprotocol/server-filesystem"
    #[arg(long, required_unless_present = "generate_cursor_config")]
    target: Option<String>,

    /// Path to the agent.yaml policy file.
    #[arg(long, default_value = "agent.yaml")]
    policy: String,

    /// Path to the audit log file. MUST NOT be stdout.
    #[arg(long, default_value = "aip-audit.jsonl")]
    audit: String,

    /// Enable verbose logging to stderr.
    #[arg(long, default_value_t = false)]
    verbose: bool,

    /// Print Cursor IDE MCP config JSON and exit.
    /// Requires --target and --policy.
    #[arg(long, default_value_t = false)]
    generate_cursor_config: bool,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize tracing to stderr (never stdout)
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .init();

    let args = Args::parse();

    if args.generate_cursor_config {
        generate_cursor_config(
            args.target.as_deref().unwrap_or(""),
            &args.policy,
        )?;
        return Ok(());
    }

    let target = args.target.as_deref().unwrap(); // Required unless generate_cursor_config

    // --- Load policy --------------------------------------------------------
    let engine = Arc::new(
        policy::Engine::load_from_file(&args.policy)
            .with_context(|| format!("Failed to load policy: {}", args.policy))?,
    );

    eprintln!("[aip-proxy] Loaded policy: {} (API: {})", engine.policy_name(), engine.api_version());
    eprintln!("[aip-proxy] Allowed tools: {:?}", engine.allowed_tools());
    eprintln!("[aip-proxy] Mode: {}", engine.mode());

    // --- Audit logger -------------------------------------------------------
    let audit_mode = if engine.is_monitor_mode() {
        PolicyMode::Monitor
    } else {
        PolicyMode::Enforce
    };
    let audit_logger = Arc::new(
        audit::Logger::new(audit::Config {
            file_path: args.audit.clone(),
            mode: audit_mode,
        })
        .with_context(|| format!("Failed to open audit log: {}", args.audit))?,
    );
    eprintln!("[aip-proxy] Audit logging to: {}", args.audit);

    // --- DLP scanner --------------------------------------------------------
    let dlp_scanner: Option<Arc<dlp::Scanner>> = if let Some(dlp_cfg) = engine.dlp_config() {
        if dlp_cfg.is_enabled() {
            let scanner = dlp::Scanner::new(dlp_cfg)
                .context("Failed to initialize DLP scanner")?;
            eprintln!(
                "[aip-proxy] DLP enabled: {} patterns: {:?}",
                scanner.pattern_count(),
                scanner.pattern_names()
            );
            Some(Arc::new(scanner))
        } else {
            eprintln!("[aip-proxy] WARNING: DLP is disabled. Secrets may appear in audit logs.");
            None
        }
    } else {
        eprintln!("[aip-proxy] WARNING: DLP is disabled. Secrets may appear in audit logs.");
        None
    };

    // --- Identity manager (v1alpha2) ----------------------------------------
    if let Some(id_cfg) = engine.identity_config() {
        if id_cfg.enabled.unwrap_or(false) {
            let config = identity::Config {
                enabled: true,
                token_ttl: id_cfg.token_ttl.clone(),
                rotation_interval: id_cfg.rotation_interval.clone(),
                require_token: id_cfg.require_token.unwrap_or(false),
                session_binding: id_cfg.session_binding.unwrap_or(false),
            };
            let mgr = identity::Manager::new(
                engine.policy_name(),
                engine.policy_path(),
                engine.policy_data(),
                config,
            )?;
            mgr.on_token_issued(|token| {
                eprintln!(
                    "[aip-proxy] Identity token issued: session={}, expires={}",
                    token.session_id, token.expires_at
                );
            });
            let session_id = mgr.session_id().to_string();
            Arc::clone(&mgr).start().await?;
            eprintln!("[aip-proxy] Identity management enabled: session={}", session_id);
        }
    }

    // --- Prompter -----------------------------------------------------------
    let prompter = Arc::new(ui::Prompter::new(ui::PrompterConfig::default()));
    if ui::is_headless() {
        eprintln!("[aip-proxy] Warning: headless environment detected - action=ask will auto-deny");
    }

    // --- Build proxy --------------------------------------------------------
    let proxy_config = proxy::Config {
        target: target.to_string(),
        verbose: args.verbose,
    };
    let proxy = Arc::new(proxy::Proxy::new(
        proxy_config,
        Arc::clone(&engine),
        Arc::clone(&audit_logger),
        dlp_scanner,
        prompter,
    ));

    // --- Signal handling ----------------------------------------------------
    // SIGTERM / SIGINT: flush audit log and exit.
    // We don't need to explicitly kill the subprocess - when our process exits,
    // the subprocess's stdin pipe closes, which signals it to shut down.
    #[cfg(unix)]
    {
        let audit_clone = Arc::clone(&audit_logger);
        tokio::spawn(async move {
            let mut sigterm = signal(SignalKind::terminate())
                .expect("failed to register SIGTERM handler");
            let mut sigint = signal(SignalKind::interrupt())
                .expect("failed to register SIGINT handler");
            tokio::select! {
                _ = sigterm.recv() => eprintln!("[aip-proxy] SIGTERM received"),
                _ = sigint.recv() => eprintln!("[aip-proxy] SIGINT received"),
            }
            eprintln!("[aip-proxy] Flushing audit log...");
            let _ = audit_clone.sync();
            std::process::exit(0);
        });
    }

    // --- Run ----------------------------------------------------------------
    let exit_code = proxy.run().await;

    // Flush before exit
    if let Err(e) = audit_logger.sync() {
        eprintln!("[aip-proxy] Warning: failed to sync audit log: {}", e);
    }

    std::process::exit(exit_code);
}

// ---------------------------------------------------------------------------
// Cursor IDE config generator
// ---------------------------------------------------------------------------

/// Emits a ~/.cursor/mcp.json snippet that wraps the target MCP server with
/// AIP policy enforcement.
fn generate_cursor_config(target: &str, policy_path: &str) -> Result<()> {
    let exec_path = std::env::current_exe()
        .context("Failed to resolve current executable path")?
        .canonicalize()
        .context("Failed to canonicalize executable path")?;

    let policy_abs = PathBuf::from(policy_path)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(policy_path));

    if !policy_abs.exists() {
        eprintln!("Warning: policy file does not exist: {}", policy_abs.display());
    }

    let config = serde_json::json!({
        "mcpServers": {
            "protected-tool": {
                "command": exec_path.to_string_lossy(),
                "args": [
                    "--policy", policy_abs.to_string_lossy(),
                    "--target", target
                ]
            }
        }
    });

    println!("{}", serde_json::to_string_pretty(&config)?);
    eprintln!();
    eprintln!("Add the above JSON to ~/.cursor/mcp.json");
    eprintln!("Then restart Cursor to enable the protected MCP server.");
    Ok(())
}
