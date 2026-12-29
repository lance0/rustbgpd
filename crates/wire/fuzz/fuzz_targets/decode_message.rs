#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use rustbgpd_wire::Message;
use rustbgpd_wire::message::decode_message;
use rustbgpd_wire::notification::cease_subcode;
use rustbgpd_wire::notification::{
    NotificationCode, decode_shutdown_communication, extract_shutdown_communication,
};

fuzz_target!(|data: &[u8]| {
    let mut buf = Bytes::copy_from_slice(data);
    // Must never panic regardless of input
    let Ok(message) = decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN) else {
        return;
    };
    let Message::Notification(notification) = message else {
        return;
    };
    // RFC 9003 shutdown communication is parsed from received NOTIFICATION
    // bytes by the session; the framing decoder keeps the body opaque.
    let first = extract_shutdown_communication(&notification);
    let second = extract_shutdown_communication(&notification);
    assert_eq!(first, second, "shutdown extraction is not deterministic");
    if let Ok(Some(reason)) = first {
        assert!(
            reason.len() <= 255,
            "shutdown reason exceeds its length octet"
        );
        assert!(
            std::str::from_utf8(reason.as_bytes()).is_ok(),
            "shutdown reason is not UTF-8"
        );
    }
    if notification.code == NotificationCode::Cease
        && matches!(
            notification.subcode,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN | cease_subcode::ADMINISTRATIVE_RESET
        )
    {
        let direct = decode_shutdown_communication(&notification.data);
        let extracted = first.ok().flatten().map(str::to_owned);
        assert_eq!(
            extracted, direct,
            "direct shutdown extraction disagrees with the payload decoder"
        );
    }
    if notification.code == NotificationCode::Cease
        && notification.subcode == cease_subcode::HARD_RESET
    {
        let mut inner = notification.data.as_ref();
        if let [inner_code, inner_subcode, rest @ ..] = inner
            && *inner_code == NotificationCode::Cease.as_u8()
            && matches!(
                *inner_subcode,
                cease_subcode::ADMINISTRATIVE_SHUTDOWN | cease_subcode::ADMINISTRATIVE_RESET
            )
        {
            inner = rest;
            let direct = decode_shutdown_communication(inner);
            let extracted = first.ok().flatten().map(str::to_owned);
            assert_eq!(
                extracted, direct,
                "Hard Reset shutdown extraction disagrees with the inner payload decoder"
            );
        }
    }
});
