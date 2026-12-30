#![no_main]
//! Fuzz kernel netlink messages (route, link, neighbor, bridge FDB, raw
//! nexthop dumps, and raw bridge VLAN tunnel dumps).

use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 65_536;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    #[cfg(target_os = "linux")]
    rustbgpd_evpn_linux::linux::fuzz_support::fuzz_netlink_kernel(data);
});
