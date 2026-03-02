# AIP - Agent Identity Protocol Proxy (Rust)

A policy enforcement proxy for MCP (Model Context Protocol) that intercepts
tool calls and enforces security policies between AI agents and tool servers.

This is a Rust port of the Go reference implementation.

## Architecture

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  MCP Client │────▶│    AIP Proxy     │────▶│   MCP Server    │
│   (Agent)   │◀────│  Policy Engine   │◀────│  (Subprocess)   │
└─────────────┘     └──────────────────┘     └─────────────────┘
```

## Building

```bash
cargo build --release
# Binary is at: target/release/aip
```

## Usage

```bash
# Monitor mode (logs violations but doesn't block)
target/release/aip  --target "npx @mcp/server" --policy examples/monitor-mode.yaml --verbose

# Generate Cursor IDE configuration
target/release/aip  --generate-cursor-config \
    --policy examples/read-only.yaml \
    --target "docker run --rm --init -i mcp/filesystem"
```

## Features

- **Tool allowlist enforcement** — Only tools explicitly listed in policy can be called.
  All others get a JSON-RPC error back to the client.
- **Argument validation** — Per-argument regex patterns validate values before
  forwarding. Useful for restricting file paths, URLs, shell arguments.
- **Protected paths** — Dedicated path-pattern blocking with forensic audit entries.
- **Rate limiting** — Per-tool call-rate caps with sliding window tracking.
- **Human-in-the-Loop** (`action: ask`) — Pauses the proxy and prompts the user
  via `/dev/tty` before forwarding. Auto-denies in headless/CI environments.
- **DLP redaction** — Downstream responses are scanned for secrets (API keys,
  passwords, PII) and redacted before reaching the agent.
- **DLP stderr filtering** — Subprocess stderr is optionally filtered through the
  same DLP rules to prevent leakage through error output.
- **Monitor mode** — Policy violations are logged but all requests pass through.
  Use this to audit before switching to enforce mode.
- **JSONL audit log** — Every tool call, decision, and DLP event is appended to
  an audit file. Never written to stdout.
- **Method-level access control** — Restrict which JSON-RPC methods are reachable
  at all (e.g., block `resources/read` entirely).
- **Identity tokens** (v1alpha2) — Session-bound tokens with TTL and rotation
  for downstream verifier integration.

## Stream Safety

The proxy is careful about where output goes:

| Stream     | Purpose                                                  |
| ---------- | -------------------------------------------------------- |
| `stdout`   | JSON-RPC transport (client ↔ proxy). **Never** log here. |
| `stderr`   | Operational logs, DLP alerts, policy decisions.          |
| audit file | JSONL compliance trail. Default: `aip-audit.jsonl`.      |

## Policy File Format

```yaml
apiVersion: aip.dev/v1alpha1
kind: AgentPolicy
metadata:
  name: my-policy

spec:
  mode: enforce # or "monitor"

  methods:
    allow:
      - tools/call
      - tools/list
      - initialize

  tools:
    - name: read_file
      action: allow
      args:
        - name: path
          pattern: "^/home/[\\w/\\-\\.]+$"
          description: "Only allow reads under /home"

    - name: write_file
      action: ask # Require human approval

    - name: delete_file
      action: deny

    - name: execute_command
      action: allow
      rate_limit:
        max_calls: 10
        window_seconds: 60

  dlp:
    enabled: true
    filter_stderr: true
    patterns:
      - name: aws-key
        pattern: "AKIA[0-9A-Z]{16}"
        replacement: "[REDACTED:AWS-KEY]"
```

## Viewing Audit Logs

```bash
# Pretty print
cat aip-audit.jsonl | jq '.'

# Show only violations
cat aip-audit.jsonl | jq 'select(.violation == true)'

# Show DLP events
cat aip-audit.jsonl | jq 'select(.event == "dlp_triggered")'

# Show blocked tool calls
cat aip-audit.jsonl | jq 'select(.event == "tool_call" and .decision == "block")'
```

## Module Structure

```
src/
  main.rs       Entry point, CLI arg parsing, initialization, signal handling
  proxy.rs      Core MitM engine: upstream/downstream IO loops
  policy.rs     YAML policy loader and decision engine
  audit.rs      JSONL audit logger (file only, never stdout)
  dlp.rs        Regex-based sensitive data scanner and redactor
  ui.rs         Human-in-the-Loop terminal prompter with rate limiting
  identity.rs   Session token management (v1alpha2)
  protocol.rs   JSON-RPC 2.0 types and error constructors
```

## Docker Targets

When wrapping a Docker-based MCP server, use `--init` and `-i` flags to ensure
proper signal propagation and stdin handling:

```bash
aip --target "docker run --rm --init -i mcp/filesystem /data" \
    --policy examples/read-only.yaml
```

The `--rm` flag ensures container cleanup on exit.
The `--init` flag routes signals correctly inside the container.
The `-i` flag keeps stdin open for the JSON-RPC stream.

## Known Limitations

- **Network egress** — The proxy enforces tool-level authorization but does not
  restrict network egress from the MCP server subprocess. A compromised server
  could still exfiltrate data via HTTP. See the original Go implementation's
  `TODO(v1beta1)` for proposed approaches (eBPF, network namespaces, etc.).
- **Command parsing** — The `--target` value is split on whitespace. Arguments
  containing spaces require a shell wrapper script.
- **HitL timeout** — The `/dev/tty` read in `ui.rs` is blocking with no
  async cancellation. A future improvement would use `tokio::time::timeout`
  with a dedicated thread.
