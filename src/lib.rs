#![deny(unsafe_code)]
#![cfg_attr(
    feature = "bench-internals",
    allow(dead_code, unfulfilled_lint_expectations, unused_imports)
)]

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod config;
#[cfg(all(feature = "bench-internals", not(test)))]
#[doc(hidden)]
pub mod gnmi_fuzz;
#[cfg(all(feature = "bench-internals", not(test)))]
mod gnmi_set_bridge;
#[cfg(all(feature = "bench-internals", not(test)))]
#[doc(hidden)]
pub mod metrics_http_fuzz;
#[cfg(all(feature = "bench-internals", not(test)))]
mod metrics_server;
#[cfg(all(feature = "bench-internals", not(test)))]
#[doc(hidden)]
pub mod ra_fuzz;
#[cfg(all(feature = "bench-internals", not(test)))]
#[path = "ra_discovery/packet.rs"]
mod ra_packet;
#[cfg(all(feature = "bench-internals", not(test)))]
#[doc(hidden)]
pub mod state_fuzz;
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub use rustbgpd_api::{gnmi, gnmi_dialout};

#[cfg(all(feature = "bench-internals", not(test)))]
mod runtime_state;
#[cfg(all(feature = "bench-internals", not(test)))]
pub(crate) use runtime_state::{PinnedRuntimeStateDirectory, open_state_child_directory};
#[cfg(all(feature = "bench-internals", not(test)))]
use rustbgpd_evpn_linux::linux::netlink_request;
#[cfg(all(feature = "bench-internals", not(test)))]
#[path = "blackhole/owned_state.rs"]
mod blackhole_owned_state;
#[cfg(all(feature = "bench-internals", not(test)))]
mod config_history;
#[cfg(all(feature = "bench-internals", not(test)))]
mod confirm_journal;
#[cfg(all(feature = "bench-internals", not(test)))]
mod fib_runtime;
#[cfg(all(feature = "bench-internals", not(test)))]
mod gr_restart_marker;
#[cfg(all(target_os = "linux", feature = "bench-internals", not(test)))]
mod kernel_next_hop;
#[cfg(all(feature = "bench-internals", not(test)))]
mod kernel_route_notify;
#[cfg(all(feature = "bench-internals", not(test)))]
mod route_event_window;

#[cfg(feature = "bench-internals")]
mod fib_common;

#[cfg(feature = "bench-internals")]
mod fib;

#[cfg(feature = "bench-internals")]
mod forwarding_state;

// `config`'s reload-diff logic reaches only the pure plan decomposer. Its
// supported-shape policy lives in `rustbgpd-evpn`, so exposing config no
// longer pulls daemon actors into the library target (LAN-1002).
#[cfg(feature = "bench-internals")]
mod evpn_plan_decomposer;

// `fib` and `forwarding_state` unit tests use shared builders from
// `crate::test_support`. The lib needs its own declaration for Clippy
// and tests with `bench-internals`; those builders depend only on the
// mirrored `config` and `fib` modules.
#[cfg(all(test, feature = "bench-internals"))]
mod test_support;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench_internals {
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    pub use crate::config::FibTableConfig;
    use rustbgpd_rib::FibInstallCandidate;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FibIntentCounts {
        pub routes: usize,
        pub drops: usize,
        pub frozen_tables: usize,
        pub frozen_eligible_keys: usize,
    }

    #[must_use]
    pub fn project_fib_intent_counts(
        tables: &[FibTableConfig],
        candidates: &[FibInstallCandidate],
        peer_groups: &BTreeMap<rustbgpd_rib::PeerId, String>,
    ) -> FibIntentCounts {
        let intent =
            crate::fib::project_fib_intent_with_peer_groups(tables, candidates, peer_groups);
        FibIntentCounts {
            routes: intent.routes.len(),
            drops: intent.drops.len(),
            frozen_tables: intent.frozen_tables.len(),
            frozen_eligible_keys: intent.retained_keys.len(),
        }
    }
}
