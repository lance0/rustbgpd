//! rustbgpd-bmp — BMP exporter (RFC 7854, RFC 8671, RFC 9069)
//!
//! Unidirectional BGP Monitoring Protocol exporter. Streams BGP
//! session state and raw UPDATE PDUs to configured collectors,
//! including post-policy Adj-RIB-In and Adj-RIB-Out monitoring
//! (RFC 7854 / RFC 8671) and Loc-RIB instance monitoring with
//! collector-connect table sync (RFC 9069). Collectors are framed per configured [`BmpVersion`]:
//! v3 (default) or v4 TLV framing per draft-ietf-grow-bmp-tlv-21
//! (pre-IANA; see [`tlv`]).

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

pub mod client;
pub mod codec;
pub mod manager;
pub mod status;
pub mod tlv;
pub mod types;

pub use client::BmpClient;
pub use manager::BmpManager;
pub use status::{BmpClientStatusGuard, BmpCollectorStatus, BmpCollectorStatusHandle};
pub use types::{
    BmpClientConfig, BmpCollectorBootstrap, BmpCollectorSpec, BmpControlEvent, BmpDumpChunk,
    BmpDumpCursor, BmpDumpRequest, BmpEvent, BmpLocRibConfig, BmpMonitorFilter, BmpPathStatus,
    BmpPeerInfo, BmpPeerType, BmpPostDumpChunk, BmpPostDumpCursor, BmpPostDumpKey,
    BmpPostDumpMessage, BmpPostDumpRequest, BmpReplay, BmpRpkiValidationCounts, BmpVersion,
    BmpVpnKeyPage, LOC_RIB_TABLE_NAME, PeerDownReason,
};
