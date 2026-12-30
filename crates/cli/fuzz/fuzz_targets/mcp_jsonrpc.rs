#![no_main]
//! Fuzz `rustbgpd-mcp` stdio JSON-RPC 2.0 line framing, handshake, tool router,
//! and client-side parameter validation.
//!
//! Oracle:
//! - Every emitted stdout line is strict JSON-RPC 2.0 (`jsonrpc == "2.0"`,
//!   exactly one of `result` or `error` on responses, integer error code and
//!   non-empty message).
//! - Repeated runs are deterministic.
//! - Initialized sessions survive malformed JSON, oversized lines, batches,
//!   unknown tools, and invalid params without wedging (verified via a trailing
//!   sentinel `ping`), expose the exact `TOOL_METHOD_PATHS` roster on
//!   `tools/list`, and reject invalid client-side `tools/call` limits with
//!   `-32602` before reaching the upstream gRPC channel.

use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 65_536;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    rustbgpd_mcp::fuzz_support::fuzz_mcp_jsonrpc(data);
});
