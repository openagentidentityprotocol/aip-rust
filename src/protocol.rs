// protocol.rs - JSON-RPC 2.0 types for MCP communication
//
// MCP uses JSON-RPC 2.0 over newline-delimited streams.
// All messages are terminated with '\n'.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

/// Standard JSON-RPC error codes plus AIP-specific extensions.
pub mod error_codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    // AIP-specific error codes (in the -32000 to -32099 range)
    pub const FORBIDDEN: i32 = -32001;
    pub const ARGUMENT_VIOLATION: i32 = -32002;
    pub const USER_DENIED: i32 = -32003;
    pub const RATE_LIMITED: i32 = -32004;
    pub const PROTECTED_PATH: i32 = -32005;
    pub const METHOD_NOT_ALLOWED: i32 = -32006;
}

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// A JSON-RPC 2.0 request. The `id` field is optional (notifications have none).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl Request {
    /// Returns true if this is a `tools/call` request.
    pub fn is_tool_call(&self) -> bool {
        self.method == "tools/call"
    }

    /// Extracts the tool name from a `tools/call` params object.
    ///
    /// MCP tools/call params shape:
    /// ```json
    /// { "name": "read_file", "arguments": { "path": "/tmp/x" } }
    /// ```
    pub fn get_tool_name(&self) -> Option<String> {
        let params = self.params.as_ref()?;
        params.get("name")?.as_str().map(|s| s.to_owned())
    }

    /// Extracts the tool arguments map from a `tools/call` params object.
    pub fn get_tool_args(&self) -> HashMap<String, Value> {
        self.params
            .as_ref()
            .and_then(|p| p.get("arguments"))
            .and_then(|a| a.as_object())
            .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Response
// ---------------------------------------------------------------------------

/// A JSON-RPC 2.0 response (success or error).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    fn error(id: Option<Value>, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    pub fn forbidden(id: Option<Value>, tool_name: &str) -> Self {
        Self::error(
            id,
            error_codes::FORBIDDEN,
            format!("Tool '{}' is not permitted by the active policy", tool_name),
            None,
        )
    }

    pub fn argument_violation(
        id: Option<Value>,
        tool_name: &str,
        failed_arg: &str,
        failed_rule: &str,
    ) -> Self {
        Self::error(
            id,
            error_codes::ARGUMENT_VIOLATION,
            format!(
                "Tool '{}' argument '{}' failed validation rule '{}'",
                tool_name, failed_arg, failed_rule
            ),
            None,
        )
    }

    pub fn user_denied(id: Option<Value>, tool_name: &str) -> Self {
        Self::error(
            id,
            error_codes::USER_DENIED,
            format!(
                "Tool '{}' was denied by the user or timed out awaiting approval",
                tool_name
            ),
            None,
        )
    }

    pub fn rate_limited(id: Option<Value>, tool_name: &str) -> Self {
        Self::error(
            id,
            error_codes::RATE_LIMITED,
            format!("Tool '{}' has exceeded its configured rate limit", tool_name),
            None,
        )
    }

    pub fn protected_path(id: Option<Value>, tool_name: &str, path: &str) -> Self {
        Self::error(
            id,
            error_codes::PROTECTED_PATH,
            format!(
                "Tool '{}' attempted to access protected path '{}'",
                tool_name, path
            ),
            None,
        )
    }

    pub fn method_not_allowed(id: Option<Value>, method: &str) -> Self {
        Self::error(
            id,
            error_codes::METHOD_NOT_ALLOWED,
            format!("Method '{}' is not permitted by the active policy", method),
            None,
        )
    }

    /// Serialize to a newline-terminated JSON string suitable for the wire.
    pub fn to_wire(&self) -> anyhow::Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------
// RpcError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}
