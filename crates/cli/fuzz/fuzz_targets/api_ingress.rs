#![no_main]
//! Drive the API request parsers with arbitrary protobuf and text payloads.
//!
//! The first byte selects the request. A refused request must get a status
//! that blames the request, the same one each time, and an accepted request
//! must keep its meaning in the server's own types.

use libfuzzer_sys::fuzz_target;
use rustbgpd_api::fuzz_support::{REQUEST_KINDS, check_request};
use tonic::Code;

fuzz_target!(|data: &[u8]| {
    let Some((&kind, payload)) = data.split_first() else {
        return;
    };
    let run = || {
        let status = check_request(kind % REQUEST_KINDS, payload).err()?;
        Some((status.code(), status.message().to_string()))
    };
    let refusal = run();
    assert_eq!(refusal, run(), "the same request got two answers");
    if let Some((code, message)) = refusal {
        assert!(
            matches!(
                code,
                Code::InvalidArgument | Code::OutOfRange | Code::Unimplemented
            ),
            "request kind {kind}: {code:?}: {message}"
        );
        assert!(!message.is_empty(), "request kind {kind}: {code:?}");
    }
});
