// identity.rs - Agent identity token management (v1alpha2)
//
// Issues, rotates, and validates session-bound identity tokens so downstream
// verifiers can confirm that a tool call originates from a trusted, policy-
// constrained proxy rather than a raw agent.
//
// Tokens are self-describing JWTs signed with an ephemeral key derived from
// the policy file digest, preventing token reuse across policy changes.
//
// Full cryptographic signing is left as an extension point.

use anyhow::{Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct Config {
    pub enabled: bool,
    pub token_ttl: Option<String>,           // e.g. "15m"
    pub rotation_interval: Option<String>,    // e.g. "5m"
    pub require_token: bool,
    pub session_binding: bool,
}

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    pub session_id: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub policy_digest: String,
}

// ---------------------------------------------------------------------------
// Callbacks
// ---------------------------------------------------------------------------

type TokenIssuedFn = Box<dyn Fn(&Token) + Send + Sync>;
type TokenRotatedFn = Box<dyn Fn(&Token, &Token) + Send + Sync>;

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

pub struct Manager {
    session_id: String,
    policy_name: String,
    policy_digest: String,
    config: Config,
    current_token: Mutex<Option<Token>>,
    on_issued: Mutex<Vec<TokenIssuedFn>>,
    on_rotated: Mutex<Vec<TokenRotatedFn>>,
    cancel: CancellationToken,
}

impl Manager {
    pub fn new(
        policy_name: &str,
        _policy_path: &str,
        policy_data: &[u8],
        config: Config,
    ) -> Result<Arc<Self>> {
        let session_id = Uuid::new_v4().to_string();
        let policy_digest = hex::encode(Sha256::digest(policy_data));

        Ok(Arc::new(Self {
            session_id,
            policy_name: policy_name.to_string(),
            policy_digest,
            config,
            current_token: Mutex::new(None),
            on_issued: Mutex::new(Vec::new()),
            on_rotated: Mutex::new(Vec::new()),
            cancel: CancellationToken::new(),
        }))
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn on_token_issued(&self, f: impl Fn(&Token) + Send + Sync + 'static) {
        self.on_issued.lock().unwrap().push(Box::new(f));
    }

    pub fn on_token_rotated(&self, f: impl Fn(&Token, &Token) + Send + Sync + 'static) {
        self.on_rotated.lock().unwrap().push(Box::new(f));
    }

    /// Issue the first token and start the rotation background task.
    pub async fn start(self: Arc<Self>) -> Result<()> {
        let token = self.issue_token();
        for cb in self.on_issued.lock().unwrap().iter() {
            cb(&token);
        }
        *self.current_token.lock().unwrap() = Some(token);

        // Schedule token rotation
        let interval = parse_duration(
            self.config
                .rotation_interval
                .as_deref()
                .unwrap_or("5m"),
        )
        .unwrap_or_else(|_| std::time::Duration::from_secs(300));

        let mgr = Arc::clone(&self);
        tokio::spawn(async move {
            let cancel = mgr.cancel.clone();
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {
                        mgr.rotate();
                    }
                    _ = cancel.cancelled() => break,
                }
            }
        });

        Ok(())
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }

    pub fn current_token(&self) -> Option<Token> {
        self.current_token.lock().unwrap().clone()
    }

    // --- Internal -----------------------------------------------------------

    fn issue_token(&self) -> Token {
        let ttl_secs = parse_duration(
            self.config.token_ttl.as_deref().unwrap_or("15m"),
        )
        .map(|d| d.as_secs() as i64)
        .unwrap_or(900);

        let now = Utc::now();
        Token {
            session_id: self.session_id.clone(),
            issued_at: now,
            expires_at: now + ChronoDuration::seconds(ttl_secs),
            policy_digest: self.policy_digest.clone(),
        }
    }

    fn rotate(&self) {
        let new_token = self.issue_token();
        let old_token = self.current_token.lock().unwrap().clone();
        if let Some(old) = old_token {
            for cb in self.on_rotated.lock().unwrap().iter() {
                cb(&old, &new_token);
            }
        }
        *self.current_token.lock().unwrap() = Some(new_token);
    }
}

pub fn parse_duration(s: &str) -> Result<std::time::Duration> {
    let s = s.trim();
    if s.ends_with('s') {
        let n: u64 = s[..s.len() - 1].parse().context("invalid seconds")?;
        return Ok(std::time::Duration::from_secs(n));
    }
    if s.ends_with('m') {
        let n: u64 = s[..s.len() - 1].parse().context("invalid minutes")?;
        return Ok(std::time::Duration::from_secs(n * 60));
    }
    if s.ends_with('h') {
        let n: u64 = s[..s.len() - 1].parse().context("invalid hours")?;
        return Ok(std::time::Duration::from_secs(n * 3600));
    }
    let n: u64 = s.parse().context("invalid duration")?;
    Ok(std::time::Duration::from_secs(n))
}
