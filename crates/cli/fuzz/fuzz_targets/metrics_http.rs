#![no_main]
//! Fuzz the HTTP request line and headers of the metrics and health listener.
//!
//! Oracle:
//! - Independent reference model of the request-line parser agrees on status
//!   code and exact body across `/livez`, `/readyz`, `/dp-readyz`, `/metrics`,
//!   unknown paths, truncated/oversized lines, empty EOF, and invalid UTF-8.
//! - Delivering the request in arbitrary chunk sizes produces the exact same
//!   HTTP response as one whole read.
//! - Total bytes read from the stream never exceed `MAX_REQUEST_LINE` (8,192),
//!   even on 64 KiB inputs with headers, bodies, or pipelined requests.
//! - Every emitted response has valid HTTP/1.1 framing, `Connection: close`,
//!   and an exact `Content-Length`.

use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 65_536;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    rustbgpd::metrics_http_fuzz::fuzz_metrics_http(data);
});
