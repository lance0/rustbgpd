use std::net::Ipv4Addr;

use rustbgpd_wire::{Ipv4Prefix, Prefix};

/// Mixed-length synthetic IPv4 table in installation order for timing and memory profiles.
pub fn prefixes() -> Vec<Prefix> {
    let mix = [
        (16_u8, 8_000),
        (18, 4_000),
        (19, 8_000),
        (20, 16_000),
        (21, 20_000),
        (22, 36_000),
        (23, 48_000),
        (24, 260_000),
    ];
    let mut prefixes = Vec::with_capacity(400_000);
    for (len, count) in mix {
        // An odd multiplier permutes the network numbers at each length.
        let addresses =
            (0_u32..).map(|i| Ipv4Addr::from(i.wrapping_mul(0x9e37_79b9) << (32 - len)));
        prefixes.extend(
            addresses
                .filter(|addr| {
                    (1..224).contains(&addr.octets()[0])
                        && !addr.is_private()
                        && !addr.is_loopback()
                })
                .take(count)
                .map(|addr| Prefix::V4(Ipv4Prefix::new(addr, len))),
        );
    }
    prefixes
}
