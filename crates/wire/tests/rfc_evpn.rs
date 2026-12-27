//! RFC 7432 §7 and RFC 9136 §3.1: vary the inner fields, never truncate
//! the outer EVPN frame. A skipped route is not a successful decode.
use rustbgpd_wire::{decode_evpn_nlri, encode_evpn_nlri};

fn check(kind: u8, body: &[u8], valid: bool) {
    let mut frame = vec![kind, u8::try_from(body.len()).unwrap()];
    frame.extend_from_slice(body);
    let result = decode_evpn_nlri(&frame);
    if valid {
        let routes = result.unwrap();
        let mut encoded = Vec::new();
        encode_evpn_nlri(&routes, &mut encoded).unwrap();
        assert_eq!(encoded, frame);
    } else {
        assert!(result.is_err(), "accepted {frame:?} as {result:?}");
    }
}

#[test]
fn rfc_rule_evpn_ad_body_length() {
    for tag in [u32::MAX, 42] {
        let mut body = [0; 26];
        body[17] = 1;
        body[18..22].copy_from_slice(&tag.to_be_bytes());
        for len in 24..=26 {
            check(1, &body[..len], len == 25);
        }
    }
}

#[test]
fn rfc_rule_evpn_mac_ip_width_and_label_tail() {
    let mut body = [0; 49];
    body[22] = 48;
    body[23..29].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    for tail in 0..=7 {
        check(2, &body[..30 + tail], matches!(tail, 3 | 6));
    }
    for (bits, octets, valid) in [
        (32, 4, true),
        (128, 16, true),
        (4, 4, false),
        (16, 16, false),
        (64, 8, false),
        (128, 4, false),
    ] {
        body[29] = bits;
        check(2, &body[..30 + octets + 3], valid);
    }
}

#[test]
fn rfc_rule_evpn_imet_and_es_originator_width() {
    for (kind, offset) in [(3, 12), (4, 18)] {
        let mut body = [0; 36];
        body[offset - 1] = 1; // Ethernet tag (IMET) or nonzero ESI (ES).
        for (bits, octets, valid) in [
            (32, 4, true),
            (128, 16, true),
            (4, 4, false),
            (16, 16, false),
            (32, 16, false),
            (128, 4, false),
            (32, 5, false),
            (128, 17, false),
        ] {
            body[offset] = bits;
            check(kind, &body[..offset + 1 + octets], valid);
        }
    }
}

#[test]
fn rfc_rule_evpn_ip_prefix_body_and_mask_lengths() {
    for (len, max) in [(34, 32), (58, 128)] {
        let mut body = [0; 59];
        body[17] = 1; // ESI overlay index
        for size in len - 1..=len + 1 {
            check(5, &body[..size], size == len);
        }
        for bits in [max, max + 1] {
            body[22] = bits;
            check(5, &body[..len], bits == max);
        }
    }
}
