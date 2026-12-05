//! The one JSON text form for RFC 4360 extended communities.
//!
//! JSON numbers above 2^53 lose precision in common decoders (JavaScript,
//! Go `interface{}`, jq before 1.7), and most extended communities are
//! above it, so every `rbgp` JSON output prints them as strings in the one
//! lossless form `rustbgpd_policy::extcomm` defines, the same form the
//! daemon uses for VPN and labeled-unicast route entries.

pub use rustbgpd_policy::extcomm::{format, parse};
use serde::ser::{SerializeSeq, Serializer};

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
