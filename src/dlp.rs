// dlp.rs - Data Loss Prevention scanner
//
// Scans text for sensitive data (API keys, PII, secrets) using regex patterns
// defined in the policy YAML and redacts matches before they reach the client.

use anyhow::{Context, Result};
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;

use crate::policy::DlpConfig;

// ---------------------------------------------------------------------------
// Redaction event
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RedactionEvent {
    pub rule_name: String,
    pub match_count: usize,
}

// ---------------------------------------------------------------------------
// Compiled rule
// ---------------------------------------------------------------------------

struct Rule {
    name: String,
    pattern: Regex,
    replacement: String,
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

pub struct Scanner {
    rules: Vec<Rule>,
    detect_encoding: bool,
}

impl Scanner {
    pub fn new(cfg: &DlpConfig) -> Result<Self> {
        let mut rules = Vec::new();
        for p in &cfg.patterns {
            let re = Regex::new(&p.pattern)
                .with_context(|| format!("Invalid DLP pattern '{}': {}", p.name, p.pattern))?;
            rules.push(Rule {
                name: p.name.clone(),
                pattern: re,
                replacement: p
                    .replacement
                    .clone()
                    .unwrap_or_else(|| format!("[REDACTED:{}]", p.name)),
            });
        }

        Ok(Self {
            rules,
            detect_encoding: cfg.detect_encoding.unwrap_or(false),
        })
    }

    pub fn is_enabled(&self) -> bool {
        !self.rules.is_empty()
    }

    pub fn pattern_count(&self) -> usize {
        self.rules.len()
    }

    pub fn pattern_names(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.name.as_str()).collect()
    }

    pub fn detects_encoding(&self) -> bool {
        self.detect_encoding
    }

    // --- Core redaction -----------------------------------------------------

    /// Redact sensitive data in a string. Returns (redacted_text, events).
    pub fn redact(&self, input: &str) -> (String, Vec<RedactionEvent>) {
        let mut output = input.to_owned();
        let mut events = Vec::new();

        for rule in &self.rules {
            let matches: Vec<_> = rule.pattern.find_iter(&output).map(|m| m.range()).collect();
            if matches.is_empty() {
                continue;
            }
            let count = matches.len();
            output = rule
                .pattern
                .replace_all(&output, rule.replacement.as_str())
                .into_owned();
            events.push(RedactionEvent {
                rule_name: rule.name.clone(),
                match_count: count,
            });
        }

        (output, events)
    }

    /// Redact a nested JSON-compatible map (deep scan).
    /// Useful for sanitizing tool arguments before audit logging so secrets
    /// buried inside nested objects don't appear in the audit file.
    pub fn redact_map(
        &self,
        input: &HashMap<String, Value>,
    ) -> (HashMap<String, Value>, Vec<RedactionEvent>) {
        let mut all_events = Vec::new();
        let mut output = HashMap::with_capacity(input.len());

        for (k, v) in input {
            let (redacted_val, events) = self.redact_value(v);
            all_events.extend(events);
            output.insert(k.clone(), redacted_val);
        }

        (output, all_events)
    }

    // --- Internals ----------------------------------------------------------

    fn redact_value(&self, val: &Value) -> (Value, Vec<RedactionEvent>) {
        match val {
            Value::String(s) => {
                let (redacted, events) = self.redact(s);
                (Value::String(redacted), events)
            }
            Value::Object(map) => {
                let mut new_map = serde_json::Map::with_capacity(map.len());
                let mut all_events = Vec::new();
                for (k, v) in map {
                    let (rv, events) = self.redact_value(v);
                    all_events.extend(events);
                    new_map.insert(k.clone(), rv);
                }
                (Value::Object(new_map), all_events)
            }
            Value::Array(arr) => {
                let mut new_arr = Vec::with_capacity(arr.len());
                let mut all_events = Vec::new();
                for item in arr {
                    let (rv, events) = self.redact_value(item);
                    all_events.extend(events);
                    new_arr.push(rv);
                }
                (Value::Array(new_arr), all_events)
            }
            // Primitives that aren't strings - nothing to scan
            other => (other.clone(), Vec::new()),
        }
    }
}

// ---------------------------------------------------------------------------
// Filtered writer - wraps a Write impl, redacting output before it lands
// ---------------------------------------------------------------------------

use std::io::{self, Write};
use std::sync::Arc;

/// A Write adapter that runs DLP redaction on every write.
/// Used to filter subprocess stderr.
pub struct FilteredWriter<W: Write> {
    inner: W,
    scanner: Arc<Scanner>,
    prefix: String,
}

impl<W: Write> FilteredWriter<W> {
    pub fn new(inner: W, scanner: Arc<Scanner>, prefix: impl Into<String>) -> Self {
        Self {
            inner,
            scanner,
            prefix: prefix.into(),
        }
    }
}

impl<W: Write> Write for FilteredWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // We accept a loss-of-original-len here for safety
        let text = String::from_utf8_lossy(buf);
        let (redacted, _events) = self.scanner.redact(&text);
        if !self.prefix.is_empty() {
            let prefixed = format!("{} {}", self.prefix, redacted);
            self.inner.write_all(prefixed.as_bytes())?;
        } else {
            self.inner.write_all(redacted.as_bytes())?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
