//! The one JSON text form for RFC 1997 communities: the well-known name, or
//! `ASN:value`. [`crate::ribdiff_snapshot::parse_community_str`] reads it back.

pub use rustbgpd_policy::community::format;
use serde::ser::{Serialize, Serializer};

/// Serialize communities as a JSON array of [`format()`] strings.
pub struct JsonCommunities<'a>(pub &'a [u32]);

impl Serialize for JsonCommunities<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|community| format(*community)))
    }
}

/// The same form for the `high:low` text of VPN, labeled-unicast and RTC rows.
#[must_use]
pub fn from_text(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|text| {
            crate::ribdiff_snapshot::parse_community_str(text).map_or_else(|_| text.clone(), format)
        })
        .collect()
}
