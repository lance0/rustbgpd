#![no_main]
use libfuzzer_sys::fuzz_target;
use rustbgpd_wire::vpn::{
    VpnAddressFamily, decode_vpn_nlri_addpath, decode_vpn_withdraw_nlri,
    decode_vpn_withdraw_nlri_addpath, decode_vpnv4_nlri, decode_vpnv6_nlri,
    encode_vpn_nlri_addpath, encode_vpn_withdraw_nlri, encode_vpn_withdraw_nlri_addpath,
    encode_vpnv4_nlri, encode_vpnv6_nlri,
};

fuzz_target!(|data: &[u8]| {
    // Decode must never panic on arbitrary input, for either family. A
    // successful decode must round-trip: re-encoding and re-decoding yields the
    // same NLRI set (idempotent, tolerant of non-canonical padding the decoder
    // ignores).
    if let Ok(entries) = decode_vpnv4_nlri(data) {
        let mut buf = Vec::new();
        encode_vpnv4_nlri(&entries, &mut buf).expect("round-trip encode (v4)");
        let redecoded = decode_vpnv4_nlri(&buf).expect("round-trip decode (v4)");
        assert_eq!(entries, redecoded, "vpnv4 round-trip mismatch");
    }
    if let Ok(entries) = decode_vpnv6_nlri(data) {
        let mut buf = Vec::new();
        encode_vpnv6_nlri(&entries, &mut buf).expect("round-trip encode (v6)");
        let redecoded = decode_vpnv6_nlri(&buf).expect("round-trip decode (v6)");
        assert_eq!(entries, redecoded, "vpnv6 round-trip mismatch");
    }
    for family in [VpnAddressFamily::V4, VpnAddressFamily::V6] {
        // Add-Path announce NLRI: path ID + RFC 8277 NLRI.
        if let Ok(entries) = decode_vpn_nlri_addpath(data, family) {
            let mut buf = Vec::new();
            encode_vpn_nlri_addpath(&entries, family, &mut buf)
                .expect("round-trip encode (addpath)");
            let redecoded =
                decode_vpn_nlri_addpath(&buf, family).expect("round-trip decode (addpath)");
            assert_eq!(entries, redecoded, "vpn addpath round-trip mismatch");
        }
        // Withdraw mode (MP_UNREACH) ignores labels and re-encodes the
        // compatibility field; re-decoding preserves the withdrawn entries.
        if let Ok(entries) = decode_vpn_withdraw_nlri(data, family) {
            let mut buf = Vec::new();
            encode_vpn_withdraw_nlri(&entries, family, &mut buf)
                .expect("round-trip encode (withdraw)");
            let redecoded =
                decode_vpn_withdraw_nlri(&buf, family).expect("round-trip decode (withdraw)");
            assert_eq!(entries, redecoded, "vpn withdraw round-trip mismatch");
        }
        if let Ok(entries) = decode_vpn_withdraw_nlri_addpath(data, family) {
            let mut buf = Vec::new();
            encode_vpn_withdraw_nlri_addpath(&entries, family, &mut buf)
                .expect("round-trip encode (withdraw addpath)");
            let redecoded = decode_vpn_withdraw_nlri_addpath(&buf, family)
                .expect("round-trip decode (withdraw addpath)");
            assert_eq!(
                entries, redecoded,
                "vpn withdraw addpath round-trip mismatch"
            );
        }
    }
});
