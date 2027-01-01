//! rustbgpd-telemetry — Prometheus metrics and structured tracing
//!
//! Observable by default. Metrics counters exist from day one, even
//! if they read zero.
//!
//! This crate has no dependency on any other `rustbgpd-*` crate.
//! Most label values are plain strings — callers pass `state.as_str()`,
//! `"keepalive"`, etc. Reason labels covered by the
//! [`reason_labels`] contract are typed instead, so the canonical
//! vocabulary is enforced at compile time. The `peer` label has one
//! value per neighbor — the bare address built by [`peer_label`], or
//! `addr%if` ([`scoped_peer_label`]) for an IPv6 link-local neighbor, or
//! `interface:<name>` ([`interface_peer_label`]) for an interface-only one — so
//! `by (peer)`
//! aggregations and cross-family joins behave.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

mod log_writer;
pub mod logging;
pub mod metrics;
pub mod reason_labels;

pub use log_writer::{LOG_FLUSH_LIMIT, flush_logs, write_stderr};
pub use logging::{
    LOG_THROTTLE_INTERVAL, LogThrottle, LogThrottles, LoggingError, PeerLevelHandle, init_logging,
    peer_group_level_key, peer_level_layer, reload_per_peer_levels,
};
pub use metrics::{
    BgpMetrics, NextHopTrackingGauges, VRF_LABEL_PREFIX, WIRE_OTHER_LABEL, evpn_es_auto_esi_states,
    evpn_es_core_isolation_states, evpn_route_type_label, interface_peer_label,
    malformed_update_type_code_label, non_canonical_peer_labels, notification_received_labels,
    peer_label, scoped_peer_label,
};
pub use reason_labels::{NextHopOwnershipBlockReason, OtcBlockReason, RrLoopReason};
