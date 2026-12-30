#![no_main]
//! Fuzz gNMI `Set` and `Subscribe` requests through the real API service and
//! OpenConfig-to-config bridge.
//!
//! Oracle:
//! - Refused `Set` requests produce deterministic client/precondition status
//!   codes with non-empty messages and leave the config and pending-commit
//!   state byte-for-byte unchanged (no partial apply across multi-op requests).
//! - Read-only listeners always refuse `Set` with `PermissionDenied` before
//!   invoking the mutation hook.
//! - Refused and accepted `Subscribe` requests across `ONCE`, `POLL`, and
//!   `STREAM` (`SAMPLE` and `ON_CHANGE`) produce valid deterministic status
//!   codes, leak zero subscribe or render slot permits, and leave subsequent
//!   baseline `ONCE` probes unchanged.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use libfuzzer_sys::fuzz_target;
use prost::Message as _;
use rustbgpd::gnmi_fuzz::InMemorySetState;
use rustbgpd_api::fuzz_support::{gnmi_set_call, gnmi_subscribe_sequence};
use rustbgpd_api::gnmi;
use rustbgpd_api::server::{GnmiSetFn, GnmiSetOutcome};
use tonic::Code;

const MAX_INPUT_BYTES: usize = 65_536;

fn split_frames(mut payload: &[u8], max_frames: usize) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    while frames.len() < max_frames && payload.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
        payload = &payload[2..];
        if len == 0 || len > payload.len() {
            break;
        }
        frames.push(&payload[..len]);
        payload = &payload[len..];
    }
    frames
}

fn check_read_only_set(request: &gnmi::SetRequest) {
    let called = Arc::new(AtomicBool::new(false));
    let spy = Arc::clone(&called);
    let hook: GnmiSetFn = Arc::new(move |_tx, _ctx| {
        spy.store(true, Ordering::SeqCst);
        Box::pin(async { Ok(GnmiSetOutcome::default()) })
    });
    let err = gnmi_set_call(true, request.clone(), Some(hook))
        .expect_err("read-only listener must always refuse gNMI Set");
    assert_eq!(
        err.code(),
        Code::PermissionDenied,
        "read-only Set returned {:?}: {}",
        err.code(),
        err.message()
    );
    assert!(
        !called.load(Ordering::SeqCst),
        "read-only Set invoked state mutation hook"
    );
}

fn check_set_sequence(requests: &[gnmi::SetRequest]) {
    let state = InMemorySetState::baseline();

    for request in requests {
        let before = state.snapshot();
        let result = gnmi_set_call(false, request.clone(), Some(state.set_handler()));
        match result {
            Ok(response) => {
                let expected_ops =
                    request.delete.len() + request.replace.len() + request.update.len();
                assert_eq!(
                    response.response.len(),
                    expected_ops,
                    "SetResponse operation count disagreed with request"
                );
                state.assert_reloads();
            }
            Err(status) => {
                assert!(
                    matches!(
                        status.code(),
                        Code::InvalidArgument
                            | Code::OutOfRange
                            | Code::Unimplemented
                            | Code::NotFound
                            | Code::FailedPrecondition
                            | Code::PermissionDenied
                    ),
                    "unexpected gNMI Set refusal code {:?}: {}",
                    status.code(),
                    status.message()
                );
                assert!(
                    !status.message().is_empty(),
                    "gNMI Set refusal had empty message for {:?}",
                    status.code()
                );
                assert_eq!(
                    state.snapshot(),
                    before,
                    "gNMI Set mutated state after refusal {:?}",
                    status.code()
                );

                // Determinism: replaying the exact same refused request returns the
                // exact same status and still leaves state unchanged.
                let replay = gnmi_set_call(false, request.clone(), Some(state.set_handler()))
                    .expect_err("refused gNMI Set succeeded on replay");
                assert_eq!(
                    (status.code(), status.message()),
                    (replay.code(), replay.message()),
                    "refused gNMI Set status was non-deterministic"
                );
                assert_eq!(state.snapshot(), before);
            }
        }
    }
}

fn check_subscribe_requests(requests: &[gnmi::SubscribeRequest], with_on_change: bool) {
    if let Err(status) = gnmi_subscribe_sequence(requests, with_on_change) {
        assert!(
            matches!(
                status.code(),
                Code::InvalidArgument
                    | Code::OutOfRange
                    | Code::Unimplemented
                    | Code::NotFound
                    | Code::ResourceExhausted
            ),
            "unexpected gNMI Subscribe refusal code {:?}: {}",
            status.code(),
            status.message()
        );
        assert!(
            !status.message().is_empty(),
            "gNMI Subscribe refusal had empty message for {:?}",
            status.code()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Some((&mode, payload)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => {
            let Ok(req) = gnmi::SetRequest::decode(payload) else {
                return;
            };
            check_set_sequence(std::slice::from_ref(&req));
            check_read_only_set(&req);
        }
        1 => {
            let frames = split_frames(payload, 3);
            let mut reqs = Vec::with_capacity(frames.len());
            for frame in frames {
                if let Ok(req) = gnmi::SetRequest::decode(frame) {
                    reqs.push(req);
                }
            }
            if !reqs.is_empty() {
                check_set_sequence(&reqs);
            }
        }
        2 | 3 => {
            let Ok(req) = gnmi::SubscribeRequest::decode(payload) else {
                return;
            };
            check_subscribe_requests(&[req], mode % 5 == 3);
        }
        _ => {
            let frames = split_frames(payload, 4);
            let mut reqs = Vec::with_capacity(frames.len());
            for frame in frames {
                if let Ok(req) = gnmi::SubscribeRequest::decode(frame) {
                    reqs.push(req);
                }
            }
            check_subscribe_requests(&reqs, true);
        }
    }
});
