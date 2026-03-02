// policy.rs - Policy engine for AIP
//
// Loads an agent.yaml file and evaluates tool/call requests against:
//   - tool allowlist
//   - per-argument regex validation
//   - protected path patterns
//   - rate limits
//   - method-level access control
//   - monitor vs enforce mode

use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Policy YAML schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyFile {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub kind: Option<String>,
    pub metadata: Option<Metadata>,
    pub spec: Option<Spec>,
    pub identity: Option<IdentityConfig>,
    pub server: Option<ServerConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Metadata {
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Spec {
    pub mode: Option<String>,
    pub tools: Option<Vec<ToolPolicy>>,
    pub methods: Option<MethodPolicy>,
    pub dlp: Option<DlpConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolPolicy {
    pub name: String,
    #[serde(default)]
    pub action: String, // "allow" | "deny" | "ask"
    pub args: Option<Vec<ArgRule>>,
    pub protected_paths: Option<Vec<String>>,
    pub rate_limit: Option<RateLimitConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ArgRule {
    pub name: String,
    pub pattern: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitConfig {
    pub max_calls: u32,
    pub window_seconds: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MethodPolicy {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DlpConfig {
    pub enabled: Option<bool>,
    #[serde(default)]
    pub patterns: Vec<DlpPattern>,
    pub filter_stderr: Option<bool>,
    pub detect_encoding: Option<bool>,
}

impl DlpConfig {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(false)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DlpPattern {
    pub name: String,
    pub pattern: String,
    pub replacement: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct IdentityConfig {
    pub enabled: Option<bool>,
    pub token_ttl: Option<String>,
    pub rotation_interval: Option<String>,
    pub require_token: Option<bool>,
    pub session_binding: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ServerConfig {
    pub enabled: Option<bool>,
    pub listen: Option<String>,
    pub tls: Option<TlsConfig>,
    pub endpoints: Option<EndpointsConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TlsConfig {
    pub cert: Option<String>,
    pub key: Option<String>,
    pub client_ca: Option<String>,
    pub require_client_cert: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EndpointsConfig {
    pub validate: Option<String>,
    pub health: Option<String>,
    pub metrics: Option<String>,
}

// ---------------------------------------------------------------------------
// Policy action
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Allow,
    Deny,
    Ask,
    RateLimited,
    ProtectedPath,
}

// ---------------------------------------------------------------------------
// Policy decision
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Decision {
    /// Whether the request should be forwarded to the subprocess.
    pub allowed: bool,
    /// True if a policy rule was violated (even if allowed via monitor mode).
    pub violation_detected: bool,
    /// The action that produced this decision.
    pub action: Action,
    /// Human-readable reason for the decision.
    pub reason: String,
    /// The argument name that failed validation (if any).
    pub failed_arg: Option<String>,
    /// The rule pattern that failed (if any).
    pub failed_rule: Option<String>,
    /// The protected path that was accessed (if any).
    pub protected_path: Option<String>,
}

impl Decision {
    fn allow() -> Self {
        Self {
            allowed: true,
            violation_detected: false,
            action: Action::Allow,
            reason: "Permitted by policy".into(),
            failed_arg: None,
            failed_rule: None,
            protected_path: None,
        }
    }

    fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            violation_detected: true,
            action: Action::Deny,
            reason: reason.into(),
            failed_arg: None,
            failed_rule: None,
            protected_path: None,
        }
    }

    fn deny_monitor(reason: impl Into<String>) -> Self {
        // Violation but allowed through in monitor mode.
        Self {
            allowed: true,
            violation_detected: true,
            action: Action::Deny,
            reason: reason.into(),
            failed_arg: None,
            failed_rule: None,
            protected_path: None,
        }
    }
}

pub struct MethodDecision {
    pub allowed: bool,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Rate limiter state (per-tool)
// ---------------------------------------------------------------------------

struct RateLimiterState {
    calls: Vec<Instant>,
    config: RateLimitConfig,
}

impl RateLimiterState {
    fn new(config: RateLimitConfig) -> Self {
        Self { calls: Vec::new(), config }
    }

    /// Returns true if within the rate limit, recording the call if so.
    fn check_and_record(&mut self) -> bool {
        let window = Duration::from_secs(self.config.window_seconds);
        let now = Instant::now();
        // Evict expired entries
        self.calls.retain(|t| now.duration_since(*t) < window);
        if self.calls.len() < self.config.max_calls as usize {
            self.calls.push(now);
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Compiled tool rule
// ---------------------------------------------------------------------------

struct CompiledToolRule {
    raw: ToolPolicy,
    arg_patterns: Vec<(String, Regex)>,
    protected_path_patterns: Vec<Regex>,
    rate_limiter: Option<Arc<Mutex<RateLimiterState>>>,
}

impl CompiledToolRule {
    fn compile(raw: ToolPolicy) -> Result<Self> {
        let mut arg_patterns = Vec::new();
        if let Some(args) = &raw.args {
            for rule in args {
                let re = Regex::new(&rule.pattern)
                    .with_context(|| format!("Invalid regex in arg rule '{}': {}", rule.name, rule.pattern))?;
                arg_patterns.push((rule.name.clone(), re));
            }
        }

        let mut protected_path_patterns = Vec::new();
        if let Some(paths) = &raw.protected_paths {
            for p in paths {
                let re = Regex::new(p)
                    .with_context(|| format!("Invalid protected path regex for tool '{}': {}", raw.name, p))?;
                protected_path_patterns.push(re);
            }
        }

        let rate_limiter = raw.rate_limit.as_ref().map(|cfg| {
            Arc::new(Mutex::new(RateLimiterState::new(cfg.clone())))
        });

        Ok(Self { raw, arg_patterns, protected_path_patterns, rate_limiter })
    }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

pub struct Engine {
    raw: PolicyFile,
    rules: HashMap<String, CompiledToolRule>,
    policy_path: String,
    policy_data: Vec<u8>,
}

impl Engine {
    pub fn load_from_file(path: &str) -> Result<Self> {
        let data = fs::read(path)
            .with_context(|| format!("Failed to read policy file: {}", path))?;
        let file: PolicyFile = serde_yaml::from_slice(&data)
            .with_context(|| format!("Failed to parse policy YAML: {}", path))?;

        let mut rules = HashMap::new();
        if let Some(spec) = &file.spec {
            if let Some(tools) = &spec.tools {
                for tool in tools.clone() {
                    let name = tool.name.clone();
                    let compiled = CompiledToolRule::compile(tool)
                        .with_context(|| format!("Failed to compile rule for tool '{}'", name))?;
                    rules.insert(name, compiled);
                }
            }
        }

        Ok(Self {
            raw: file,
            rules,
            policy_path: path.to_string(),
            policy_data: data,
        })
    }

    // --- Accessors ----------------------------------------------------------

    pub fn policy_name(&self) -> &str {
        self.raw
            .metadata
            .as_ref()
            .and_then(|m| m.name.as_deref())
            .unwrap_or("<unnamed>")
    }

    pub fn api_version(&self) -> &str {
        self.raw.api_version.as_deref().unwrap_or("unknown")
    }

    pub fn policy_path(&self) -> &str {
        &self.policy_path
    }

    pub fn policy_data(&self) -> &[u8] {
        &self.policy_data
    }

    pub fn allowed_tools(&self) -> Vec<String> {
        self.rules
            .values()
            .filter(|r| r.raw.action.to_lowercase() != "deny")
            .map(|r| r.raw.name.clone())
            .collect()
    }

    pub fn mode(&self) -> &str {
        self.raw
            .spec
            .as_ref()
            .and_then(|s| s.mode.as_deref())
            .unwrap_or("enforce")
    }

    pub fn is_monitor_mode(&self) -> bool {
        self.mode().to_lowercase() == "monitor"
    }

    pub fn dlp_config(&self) -> Option<&DlpConfig> {
        self.raw.spec.as_ref()?.dlp.as_ref()
    }

    pub fn identity_config(&self) -> Option<&IdentityConfig> {
        self.raw.identity.as_ref()
    }

    pub fn server_config(&self) -> Option<&ServerConfig> {
        self.raw.server.as_ref()
    }

    // --- Method-level check -------------------------------------------------

    pub fn is_method_allowed(&self, method: &str) -> MethodDecision {
        let method_policy = self
            .raw
            .spec
            .as_ref()
            .and_then(|s| s.methods.as_ref());

        let Some(mp) = method_policy else {
            // No method policy defined - allow all methods.
            return MethodDecision { allowed: true, reason: "No method restrictions configured".into() };
        };

        // Explicit deny takes priority.
        if mp.deny.iter().any(|d| d == method || d == "*") {
            return MethodDecision {
                allowed: false,
                reason: format!("Method '{}' is in the deny list", method),
            };
        }

        // If an allow list is present, method must be in it.
        if !mp.allow.is_empty() {
            let allowed = mp.allow.iter().any(|a| a == method || a == "*");
            if !allowed {
                return MethodDecision {
                    allowed: false,
                    reason: format!("Method '{}' is not in the allow list", method),
                };
            }
        }

        MethodDecision { allowed: true, reason: "Permitted by method policy".into() }
    }

    // --- Tool-level check ---------------------------------------------------

    pub fn is_allowed(&self, tool_name: &str, args: &HashMap<String, Value>) -> Decision {
        let monitor = self.is_monitor_mode();

        let Some(rule) = self.rules.get(tool_name) else {
            // Tool not in allowlist.
            let reason = format!("Tool '{}' is not in the policy allowlist", tool_name);
            return if monitor { Decision::deny_monitor(reason) } else { Decision::deny(reason) };
        };

        // Explicit deny action.
        if rule.raw.action.to_lowercase() == "deny" {
            let reason = format!("Tool '{}' is explicitly denied by policy", tool_name);
            return if monitor { Decision::deny_monitor(reason) } else { Decision::deny(reason) };
        }

        // ASK action - caller handles the prompt; we just signal it.
        if rule.raw.action.to_lowercase() == "ask" {
            return Decision {
                allowed: true, // Tentatively allowed pending user approval
                violation_detected: false,
                action: Action::Ask,
                reason: format!("Tool '{}' requires user approval", tool_name),
                failed_arg: None,
                failed_rule: None,
                protected_path: None,
            };
        }

        // Rate limit check.
        if let Some(limiter) = &rule.rate_limiter {
            let mut state = limiter.lock().unwrap();
            if !state.check_and_record() {
                let reason = format!("Tool '{}' exceeded its rate limit", tool_name);
                return if monitor {
                    Decision {
                        allowed: true,
                        violation_detected: true,
                        action: Action::RateLimited,
                        reason,
                        ..Decision::deny("")
                    }
                } else {
                    Decision {
                        allowed: false,
                        violation_detected: true,
                        action: Action::RateLimited,
                        reason,
                        failed_arg: None,
                        failed_rule: None,
                        protected_path: None,
                    }
                };
            }
        }

        // Protected path check.
        for (arg_name, arg_val) in args {
            if let Some(val_str) = arg_val.as_str() {
                for pattern in &rule.protected_path_patterns {
                    if pattern.is_match(val_str) {
                        let reason = format!(
                            "Tool '{}' attempted to access protected path '{}'",
                            tool_name, val_str
                        );
                        return if monitor {
                            Decision {
                                allowed: true,
                                violation_detected: true,
                                action: Action::ProtectedPath,
                                reason,
                                protected_path: Some(val_str.to_string()),
                                failed_arg: Some(arg_name.clone()),
                                failed_rule: None,
                            }
                        } else {
                            Decision {
                                allowed: false,
                                violation_detected: true,
                                action: Action::ProtectedPath,
                                reason,
                                protected_path: Some(val_str.to_string()),
                                failed_arg: Some(arg_name.clone()),
                                failed_rule: None,
                            }
                        };
                    }
                }
            }
        }

        // Argument pattern validation.
        for (arg_name, pattern) in &rule.arg_patterns {
            if let Some(val) = args.get(arg_name) {
                let val_str = match val {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                if !pattern.is_match(&val_str) {
                    let mut d = if monitor {
                        Decision::deny_monitor(format!(
                            "Argument '{}' failed validation pattern '{}'",
                            arg_name,
                            pattern.as_str()
                        ))
                    } else {
                        Decision::deny(format!(
                            "Argument '{}' failed validation pattern '{}'",
                            arg_name,
                            pattern.as_str()
                        ))
                    };
                    d.failed_arg = Some(arg_name.clone());
                    d.failed_rule = Some(pattern.as_str().to_string());
                    return d;
                }
            }
        }

        Decision::allow()
    }
}
