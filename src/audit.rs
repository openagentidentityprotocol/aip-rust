// audit.rs - JSONL audit logger
//
// All policy decisions are recorded here. This file is the compliance trail.
//
// CRITICAL: Logger writes to a file, not to stdout.
// stdout is reserved for JSON-RPC transport.

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Enforce,
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Block,
    AllowMonitor,
    RateLimited,
}

// ---------------------------------------------------------------------------
// Audit entry shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(tag = "event")]
enum AuditEntry<'a> {
    #[serde(rename = "tool_call")]
    ToolCall(ToolCallEntry<'a>),
    #[serde(rename = "method_block")]
    MethodBlock(MethodBlockEntry<'a>),
    #[serde(rename = "dlp_triggered")]
    DlpTriggered(DlpEntry<'a>),
    #[serde(rename = "protected_path_block")]
    ProtectedPathBlock(ProtectedPathEntry<'a>),
}

#[derive(Debug, Serialize)]
struct ToolCallEntry<'a> {
    timestamp: String,
    mode: PolicyMode,
    tool: &'a str,
    args: &'a HashMap<String, Value>,
    decision: &'a Decision,
    violation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_arg: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_rule: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct MethodBlockEntry<'a> {
    timestamp: String,
    method: &'a str,
    reason: &'a str,
}

#[derive(Debug, Serialize)]
struct DlpEntry<'a> {
    timestamp: String,
    rule_name: &'a str,
    match_count: usize,
}

#[derive(Debug, Serialize)]
struct ProtectedPathEntry<'a> {
    timestamp: String,
    tool: &'a str,
    path: &'a str,
    args: &'a HashMap<String, Value>,
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct Config {
    pub file_path: String,
    pub mode: PolicyMode,
}

// ---------------------------------------------------------------------------
// Logger
// ---------------------------------------------------------------------------

pub struct Logger {
    mode: PolicyMode,
    writer: Mutex<BufWriter<File>>,
}

impl Logger {
    pub fn new(cfg: Config) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.file_path)
            .with_context(|| format!("Failed to open audit log: {}", cfg.file_path))?;

        Ok(Self {
            mode: cfg.mode,
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    // --- Public logging API -------------------------------------------------

    pub fn log_tool_call(
        &self,
        tool: &str,
        args: &HashMap<String, Value>,
        decision: &Decision,
        violation: bool,
        failed_arg: Option<&str>,
        failed_rule: Option<&str>,
    ) {
        let entry = AuditEntry::ToolCall(ToolCallEntry {
            timestamp: Utc::now().to_rfc3339(),
            mode: self.mode,
            tool,
            args,
            decision,
            violation,
            failed_arg,
            failed_rule,
        });
        self.write(&entry);
    }

    pub fn log_method_block(&self, method: &str, reason: &str) {
        let entry = AuditEntry::MethodBlock(MethodBlockEntry {
            timestamp: Utc::now().to_rfc3339(),
            method,
            reason,
        });
        self.write(&entry);
    }

    pub fn log_dlp_event(&self, rule_name: &str, match_count: usize) {
        let entry = AuditEntry::DlpTriggered(DlpEntry {
            timestamp: Utc::now().to_rfc3339(),
            rule_name,
            match_count,
        });
        self.write(&entry);
    }

    pub fn log_protected_path_block(&self, tool: &str, path: &str, args: &HashMap<String, Value>) {
        let entry = AuditEntry::ProtectedPathBlock(ProtectedPathEntry {
            timestamp: Utc::now().to_rfc3339(),
            tool,
            path,
            args,
        });
        self.write(&entry);
    }

    /// Flush pending writes to disk. Call before process exit.
    pub fn sync(&self) -> Result<()> {
        self.writer
            .lock()
            .unwrap()
            .flush()
            .context("Failed to flush audit log")
    }

    // --- Internal -----------------------------------------------------------

    fn write<T: Serialize>(&self, entry: &T) {
        let mut w = self.writer.lock().unwrap();
        if let Ok(mut line) = serde_json::to_vec(entry) {
            line.push(b'\n');
            let _ = w.write_all(&line);
        }
    }
}
