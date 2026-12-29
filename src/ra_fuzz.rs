//! Entry point of the `ra_packet` fuzz target into the ICMPv6 Router
//! Advertisement and Router Solicitation validator.
//!
//! The parser in `ra_discovery::packet` takes the kernel's ICMPv6 payload,
//! source address and hop limit. This seam picks representative source and
//! hop-limit values from the target's selector and exposes the fixed
//! encoders so accepted messages can be re-encoded and parsed again.

use std::net::Ipv6Addr;

use crate::ra_packet::{self, DropReason, NdMessage};

/// Source classes the parser distinguishes, selected by a fuzz byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceClass {
    /// A link-local address (`fe80::a`).
    LinkLocal,
    /// The unspecified address (`::`).
    Unspecified,
    /// A global unicast address (`2001:db8::1`).
    Global,
}

/// Parse one ICMPv6 Router Advertisement or Router Solicitation.
///
/// Returns `Ok(("ra", router_lifetime_secs))` or `Ok(("rs", 0))` for an
/// accepted message, and the stable [`DropReason::as_str`] label for a
/// rejected one. Never panics on arbitrary bytes.
#[must_use]
pub fn parse_packet(
    icmp: &[u8],
    source_class: SourceClass,
    hop_limit: Option<u8>,
) -> Result<(&'static str, u16), &'static str> {
    let source = match source_class {
        SourceClass::LinkLocal => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x000a),
        SourceClass::Unspecified => Ipv6Addr::UNSPECIFIED,
        SourceClass::Global => Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    match ra_packet::parse(icmp, source, hop_limit) {
        Ok(NdMessage::RouterAdvertisement {
            router_lifetime_secs,
        }) => Ok(("ra", router_lifetime_secs)),
        Ok(NdMessage::RouterSolicitation) => Ok(("rs", 0)),
        Err(reason) => Err(reason.as_str()),
    }
}

/// Encode the fixed Router Advertisement template for a round-trip check.
#[must_use]
pub fn encode_router_advertisement(lifetime: u16, source_lladdr: Option<[u8; 6]>) -> Vec<u8> {
    ra_packet::encode_router_advertisement(lifetime, source_lladdr)
}

/// Encode the fixed Router Solicitation template for a round-trip check.
#[must_use]
pub fn encode_router_solicitation(source_lladdr: Option<[u8; 6]>) -> Vec<u8> {
    ra_packet::encode_router_solicitation(source_lladdr)
}

/// Every stable rejection label the parser can return, in `DropReason` order.
#[must_use]
pub fn all_drop_reasons() -> Vec<&'static str> {
    DropReason::ALL
        .iter()
        .map(|reason| reason.as_str())
        .collect()
}
