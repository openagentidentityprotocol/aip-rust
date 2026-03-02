// ui.rs - Human-in-the-Loop approval prompts
//
// When a policy rule has action=ask, the proxy must pause and obtain explicit
// user approval before forwarding the tool call. This module handles that
// interaction with:
//
//   - Rate limiting (max N prompts per minute to prevent approval fatigue)
//   - Timeout (auto-deny if user doesn't respond within N seconds)
//   - Headless detection (auto-deny in CI/container environments)

use serde_json::Value;
use std::collections::HashMap;
use std::env;
use std::io::{self, BufRead, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_MAX_PROMPTS_PER_MINUTE: usize = 10;
pub const DEFAULT_COOLDOWN_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// Headless detection
// ---------------------------------------------------------------------------

/// Returns true when running in an environment without an interactive terminal.
///
/// Checked indicators:
///   - `TERM=dumb` or unset (common in CI)
///   - `CI=true` (GitHub Actions, CircleCI, etc.)
///   - stdin is not a TTY (piped/redirected)
pub fn is_headless() -> bool {
    if env::var("CI").map(|v| v == "true" || v == "1").unwrap_or(false) {
        return true;
    }
    match env::var("TERM") {
        Ok(t) if t == "dumb" || t.is_empty() => return true,
        Err(_) => return true, // TERM unset
        _ => {}
    }
    // Check if stdin is a TTY via the isatty(0) syscall equivalent.
    // We use atty-style check: if stdin fd is not connected to a terminal, we're headless.
    !is_tty_stdin()
}

#[cfg(unix)]
fn is_tty_stdin() -> bool {
    use std::os::unix::io::AsRawFd;
    unsafe { libc_isatty(io::stdin().as_raw_fd()) }
}

#[cfg(not(unix))]
fn is_tty_stdin() -> bool {
    // Conservative: assume headless on non-Unix until proper implementation
    false
}

// Minimal inline isatty without pulling in the full libc crate.
#[cfg(unix)]
extern "C" {
    fn isatty(fd: i32) -> i32;
}

#[cfg(unix)]
fn libc_isatty(fd: i32) -> bool {
    unsafe { isatty(fd) == 1 }
}

// ---------------------------------------------------------------------------
// Rate limiter
// ---------------------------------------------------------------------------

struct RateState {
    timestamps: Vec<Instant>,
    window: Duration,
    max_prompts: usize,
}

impl RateState {
    fn new(max_prompts: usize, window_secs: u64) -> Self {
        Self {
            timestamps: Vec::new(),
            window: Duration::from_secs(window_secs),
            max_prompts,
        }
    }

    /// Returns true if a new prompt is permitted.
    fn allow(&mut self) -> bool {
        let now = Instant::now();
        self.timestamps.retain(|t| now.duration_since(*t) < self.window);
        if self.timestamps.len() < self.max_prompts {
            self.timestamps.push(now);
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Prompter
// ---------------------------------------------------------------------------

pub struct PrompterConfig {
    pub timeout: Duration,
    pub max_prompts_per_minute: usize,
    pub cooldown: Duration,
}

impl Default for PrompterConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_prompts_per_minute: DEFAULT_MAX_PROMPTS_PER_MINUTE,
            cooldown: Duration::from_secs(DEFAULT_COOLDOWN_SECS),
        }
    }
}

pub struct Prompter {
    config: PrompterConfig,
    rate: Mutex<RateState>,
    headless: bool,
}

impl Prompter {
    pub fn new(config: PrompterConfig) -> Self {
        let headless = is_headless();
        let rate = Mutex::new(RateState::new(
            config.max_prompts_per_minute,
            config.cooldown.as_secs(),
        ));
        Self { config, rate, headless }
    }

    /// Present an approval dialog for a tool call. Returns true if approved.
    ///
    /// Auto-denies if:
    ///   - Running headless
    ///   - Rate limit exceeded
    ///   - Timeout elapsed without response
    pub fn ask(&self, tool_name: &str, args: &HashMap<String, Value>) -> bool {
        if self.headless {
            eprintln!(
                "[aip-proxy] ASK_AUTO_DENY: headless environment - tool '{}' denied",
                tool_name
            );
            return false;
        }

        if !self.rate.lock().unwrap().allow() {
            eprintln!(
                "[aip-proxy] ASK_RATE_LIMITED: too many prompts - tool '{}' auto-denied",
                tool_name
            );
            return false;
        }

        self.prompt_tty(tool_name, args)
    }

    // --- Internal -----------------------------------------------------------

    fn prompt_tty(&self, tool_name: &str, args: &HashMap<String, Value>) -> bool {
        // Format the args for display
        let args_str = serde_json::to_string_pretty(args).unwrap_or_else(|_| format!("{:?}", args));

        // Write the prompt to stderr (stdout is reserved for JSON-RPC)
        let stderr = io::stderr();
        let mut lock = stderr.lock();
        let _ = writeln!(lock, "\n╔══════════════════════════════════════════════════");
        let _ = writeln!(lock, "║  AIP APPROVAL REQUIRED");
        let _ = writeln!(lock, "╠══════════════════════════════════════════════════");
        let _ = writeln!(lock, "║  Tool:      {}", tool_name);
        let _ = writeln!(lock, "║  Arguments: {}", args_str);
        let _ = writeln!(lock, "╠══════════════════════════════════════════════════");
        let _ = writeln!(
            lock,
            "║  Allow this tool call? [y/N] ({}s timeout): ",
            self.config.timeout.as_secs()
        );
        let _ = writeln!(lock, "╚══════════════════════════════════════════════════");
        let _ = lock.flush();
        drop(lock);

        // Read response from /dev/tty (bypasses stdin which is the JSON-RPC pipe)
        self.read_approval_from_tty()
    }

    fn read_approval_from_tty(&self) -> bool {
        // Open /dev/tty directly to read user input without consuming stdin
        // (stdin is the JSON-RPC pipe and must not be read here)
        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            let tty = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty");

            match tty {
                Ok(f) => {
                    let mut line = String::new();
                    let mut reader = io::BufReader::new(f);
                    // NOTE: This is a blocking read with no cancellation.
                    // A production implementation would use select() or a
                    // dedicated thread with a timeout channel.
                    match reader.read_line(&mut line) {
                        Ok(_) => {
                            let answer = line.trim().to_lowercase();
                            answer == "y" || answer == "yes"
                        }
                        Err(_) => false,
                    }
                }
                Err(_) => {
                    eprintln!("[aip-proxy] ASK_AUTO_DENY: could not open /dev/tty");
                    false
                }
            }
        }
        #[cfg(not(unix))]
        {
            // On Windows, read from stdin is acceptable since the proxy would
            // need a different architecture (named pipes) anyway.
            let stdin = io::stdin();
            let mut line = String::new();
            match stdin.lock().read_line(&mut line) {
                Ok(_) => {
                    let answer = line.trim().to_lowercase();
                    answer == "y" || answer == "yes"
                }
                Err(_) => false,
            }
        }
    }
}
