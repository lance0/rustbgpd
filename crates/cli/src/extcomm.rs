//! The one JSON text form for RFC 4360 extended communities.
//!
//! JSON numbers above 2^53 lose precision in common decoders (JavaScript,
//! Go `interface{}`, jq before 1.7), and most extended communities are
//! above it, so every `rbgp` JSON output prints them as strings:
//!
//! - `OV_VALID`, `OV_NOT_FOUND`, `OV_INVALID` for the three RFC 8097
//!   origin-validation values;
//! - `RT:<asn>:<n>`, `RT:<ipv4>:<n>`, `RO:<asn>:<n>`, `RO:<ipv4>:<n>` for
//!   transitive route targets and route origins in the encoding a policy
//!   `set` of the same text produces (two-octet AS for an ASN up to 65535,
//!   four-octet AS above it, IPv4-address specific for a dotted address);
//! - `0x` and 16 lowercase hex digits (the 8 wire octets) for every other
//!   value, including route targets the short form would not reproduce
//!   exactly, such as a four-octet-AS encoding of a small ASN.
//!
//! [`parse`] accepts every string [`format()`] produces and returns the
//! original value, so the form is lossless.

use std::net::Ipv4Addr;

use rustbgpd_policy::{
    RouteExtendedCommunityAdmin, RouteExtendedCommunityKind, encode_route_extended_community,
};
use rustbgpd_wire::ExtendedCommunity;
use serde::ser::{SerializeSeq, Serializer};

/// Render one extended community in the documented string form.
#[must_use]
pub fn format(raw: u64) -> String {
    let text = ExtendedCommunity::new(raw).to_string();
    if parse(&text) == Some(raw) {
        text
    } else {
        format!("0x{raw:016x}")
    }
}

/// Parse a string produced by [`format()`]; `None` for anything else.
#[must_use]
pub fn parse(text: &str) -> Option<u64> {
    let community = match text {
        "OV_VALID" => ExtendedCommunity::ORIGIN_VALIDATION_VALID,
        "OV_NOT_FOUND" => ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND,
        "OV_INVALID" => ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
        _ => {
            if let Some(hex) = text.strip_prefix("0x") {
                if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                return u64::from_str_radix(hex, 16).ok();
            }
            let (kind, rest) = if let Some(rest) = text.strip_prefix("RT:") {
                (RouteExtendedCommunityKind::Target, rest)
            } else {
                (
                    RouteExtendedCommunityKind::Origin,
                    text.strip_prefix("RO:")?,
                )
            };
            let (global, local) = rest.rsplit_once(':')?;
            let admin = if global.bytes().all(|b| b.is_ascii_digit()) {
                RouteExtendedCommunityAdmin::Asn(global.parse().ok()?)
            } else {
                RouteExtendedCommunityAdmin::Ipv4(global.parse::<Ipv4Addr>().ok()?)
            };
            if !local.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            encode_route_extended_community(kind, admin, local.parse().ok()?).ok()?
        }
    };
    Some(community.as_u64())
}

/// Serialize extended communities as a JSON array of [`format()`] strings.
pub struct Strings<'a>(pub &'a [u64]);

impl serde::Serialize for Strings<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for raw in self.0 {
            seq.serialize_element(&format(*raw))?;
        }
        seq.end()
    }
}

/// `#[serde(serialize_with)]` adapter for a `Vec<u64>` field.
///
/// # Errors
///
/// Returns the serializer's error.
pub fn serialize<S: Serializer>(values: &[u64], serializer: S) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(&Strings(values), serializer)
}

/// Render a list for a JSON value built with `serde_json::json!`.
#[must_use]
pub fn strings(values: &[u64]) -> Vec<String> {
    values.iter().map(|raw| format(*raw)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(raw: u64, text: &str) {
        assert_eq!(format(raw), text, "format 0x{raw:016x}");
        assert_eq!(parse(text), Some(raw), "parse {text}");
    }

    #[test]
    fn every_type_round_trips_through_one_documented_form() {
        // Route target, two-octet AS (type 0x00), with a four-octet local.
        round_trip(0x0002_fde9_ee6b_2800, "RT:65001:4000000000");
        // Route target, four-octet AS (type 0x02).
        round_trip(0x0202_fa56_ea00_0009, "RT:4200000000:9");
        // Route target, IPv4-address specific (type 0x01).
        round_trip(0x0102_c000_0201_0064, "RT:192.0.2.1:100");
        // Route origin, two-octet AS.
        round_trip(0x0003_fde9_0000_000a, "RO:65001:10");
        // RFC 8097 origin validation.
        round_trip(0x4300_0000_0000_0000, "OV_VALID");
        round_trip(0x4300_0000_0000_0001, "OV_NOT_FOUND");
        round_trip(0x4300_0000_0000_0002, "OV_INVALID");
        // BGP encapsulation, VXLAN (type 0x03, subtype 0x0c).
        round_trip(0x030c_0000_0000_0008, "0x030c000000000008");
        // Unknown and extreme values.
        round_trip(0x8899_aabb_ccdd_eeff, "0x8899aabbccddeeff");
        round_trip(u64::MAX, "0xffffffffffffffff");
        round_trip(0, "0x0000000000000000");
    }

    #[test]
    fn short_forms_that_would_change_the_value_fall_back_to_hex() {
        // Four-octet-AS encoding of an ASN that fits two octets: the short
        // text would re-encode as type 0x00.
        round_trip(0x0202_0000_fde9_0009, "0x02020000fde90009");
        // Non-transitive route target (type 0x40): same short text as 0x00.
        round_trip(0x4002_fde9_0000_0009, "0x4002fde900000009");
    }

    #[test]
    fn parse_rejects_text_outside_the_form() {
        for text in [
            "",
            "0x",
            "0x030c00000000000",
            "0x030c0000000000080",
            "0x+30c000000000008",
            "RT:65001",
            "RT:65001:+9",
            "RT:4200000000:65536",
            "RT:192.0.2.1:65536",
            "XX:65001:9",
            "65001:9",
            "9223372036854775808",
        ] {
            assert_eq!(parse(text), None, "{text:?}");
        }
    }
}
