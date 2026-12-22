#![no_main]
//! Fuzz the config-file gNMI path parser and compare dial-out subscription
//! construction with the shared dial-in STREAM validator.
//!
//! Arbitrary UTF-8 within the byte cap must parse or refuse without panicking.
//! Every accepted path has non-empty element and key names, and
//! `build_subscription_list` accepts or refuses it exactly as the dial-in
//! validator does.

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rustbgpd::gnmi;
use rustbgpd::gnmi_dialout::{
    DialoutMode, build_subscription_list, parse_path, validate_dial_in_stream_subscription_list,
};

const MAX_INPUT_BYTES: usize = 65_536;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(10);
const SAMPLE_INTERVAL_NANOS: u64 = 10_000_000_000;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let parsed = parse_path(input);
    if let Ok(path) = &parsed {
        assert!(!path.elem.is_empty(), "accepted path has no elements");
        for elem in &path.elem {
            assert!(
                !elem.name.is_empty(),
                "accepted path has an empty element name: {input:?}"
            );
            for key in elem.key.keys() {
                assert!(
                    !key.is_empty(),
                    "accepted path has an empty key name: {input:?}"
                );
            }
        }
    }

    for mode in [DialoutMode::Sample, DialoutMode::OnChange] {
        let built = build_subscription_list(&[input.to_string()], mode, SAMPLE_INTERVAL);
        let Ok(path) = &parsed else {
            assert!(
                built.is_err(),
                "build_subscription_list accepted unparseable path {input:?}"
            );
            continue;
        };
        let proto_mode = match mode {
            DialoutMode::Sample => gnmi::SubscriptionMode::Sample,
            DialoutMode::OnChange => gnmi::SubscriptionMode::OnChange,
        };
        let list = gnmi::SubscriptionList {
            prefix: None,
            subscription: vec![gnmi::Subscription {
                path: Some(path.clone()),
                mode: proto_mode as i32,
                sample_interval: SAMPLE_INTERVAL_NANOS,
                suppress_redundant: false,
                heartbeat_interval: 0,
            }],
            qos: None,
            mode: gnmi::subscription_list::Mode::Stream as i32,
            allow_aggregation: false,
            use_models: Vec::new(),
            encoding: gnmi::Encoding::JsonIetf as i32,
            updates_only: false,
        };
        let dial_in = validate_dial_in_stream_subscription_list(&list);
        assert_eq!(
            built.is_ok(),
            dial_in.is_ok(),
            "dial-out and dial-in validation differ for {input:?} mode {mode:?}: \
             dial-out={built:?} dial-in={dial_in:?}"
        );
        if let Ok(built) = built {
            assert_eq!(built.subscription.len(), 1);
            assert_eq!(built.subscription[0].path.as_ref(), Some(path));
        }
    }
});
