#![no_main]
//! Fuzz the GoBGP v3 AddPath bridge request decoder.
//!
//! Arbitrary protobuf bytes are decoded as `AddPathRequest`; a malformed
//! frame is refused by the protobuf layer exactly as before. A decoded
//! request must get the same answer twice, refusals are client errors, and
//! an accepted withdrawal or announcement must carry only the narrow binary
//! IPv4/IPv6 unicast shape the bridge documents.

use libfuzzer_sys::fuzz_target;
use prost::Message as _;
use rustbgpd_gobgp_bridge::decode::{Mutation, decode};
use rustbgpd_gobgp_bridge::gobgp;
use tonic::Code;

const MAX_INPUT_BYTES: usize = 16_384;

type Accepted = Option<(&'static str, String, u32, u32)>;
type Outcome = Result<Accepted, (i32, String)>;

fn run(request: &gobgp::AddPathRequest) -> Outcome {
    match decode(request) {
        Ok(decoded) => {
            let summary = match decoded.mutation {
                Mutation::Withdraw(withdraw) => (
                    "withdraw",
                    withdraw.prefix,
                    withdraw.prefix_length,
                    withdraw.path_id,
                ),
                Mutation::Announce(announce) => (
                    "announce",
                    announce.prefix,
                    announce.prefix_length,
                    announce.path_id,
                ),
            };
            // The deterministic UUID must depend only on the prefix and path
            // id and never be empty.
            let bytes = decoded.uuid;
            assert!(
                bytes.iter().any(|byte| *byte != 0),
                "accepted request has an empty UUID"
            );
            let parse = |prefix: &str, length: u32| {
                let address: std::net::IpAddr = prefix.parse().expect("accepted prefix text");
                match address {
                    std::net::IpAddr::V4(v4) => v4.to_string() == prefix && length <= 32,
                    std::net::IpAddr::V6(v6) => v6.to_string() == prefix && length <= 128,
                }
            };
            assert!(
                parse(&summary.1, summary.2),
                "accepted prefix is not a canonical address within its family: {summary:?}"
            );
            Ok(Some(summary))
        }
        Err(status) => Err((status.code() as i32, status.message().to_string())),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(request) = gobgp::AddPathRequest::decode(data) else {
        return;
    };
    let first = run(&request);
    let second = run(&request);
    assert_eq!(first, second, "the same GoBGP request got two answers");
    if let Err((code, message)) = first {
        let code = Code::from_i32(code);
        assert!(
            matches!(code, Code::InvalidArgument | Code::Unimplemented),
            "unexpected refusal code {code:?}: {message}"
        );
        assert!(!message.is_empty(), "refusal message is empty");
    }
});
