# Full feeds with Linux forwarding, January 2027

[Size a host](../../../how-to/size-a-host.md) uses these [measurements](measurements.json)
from development build `18eacfb2d1`. We ran one Debian 13 KVM guest at a time on a
shared host: Linux 6.12.123, two vCPUs, no swap. Each row is one run, not a sizing limit.

| Feeds | RAM | networkd | Lowest sampled `MemAvailable` | Longest gap | Result |
|---:|---:|---|---:|---:|---|
| 1 | 2 GiB | `ManageForeignRoutes=no` | 101.15 MiB | 5.763 s | Completed |
| 2 | 3 GiB | `ManageForeignRoutes=no` | 125.31 MiB | 7.695 s | Completed |
| 1 | 1.5 GiB | `ManageForeignRoutes=no` | 0 MiB | 166.298 s | Stalled on load. Only partial console samples survived. |
| 2 | 2.5 GiB | `ManageForeignRoutes=no` | 0 MiB | 9.265 s | Linux killed rustbgpd during the reconnect test. |
| 1 | 2 GiB | Stock | 0 MiB | 38.091 s | Restored the routes but fell below the reserve. |

We sampled the whole guest, aiming for 50 ms between readings. A lower value could
fall between samples. The 100 MiB reserve was a test target, not a guarantee.

## Repeat the workload

1. Replay the Route Views `route-views2` and `route-views6` tables from December 23,
   2026 at 10:00 UTC. Use AS2497 (1,082,684 IPv4 and 257,449 IPv6 prefixes), then
   add AS2914 (1,076,978 and 253,797). Exclude defaults, AS sets and loops through
   the lab ASes. Prepend AS65011 and AS65012 respectively and use each peer
   as its next hop. Accept both families, install one best
   route per prefix in table 1000 at metric 200 and export only two local routes.
2. After load, rest for 15 seconds. Drop and restore each peer separately, waiting
   for the routes to settle between changes. Reload the export policy to change
   the community on the two local routes. Check the new tag on the wire.
3. Change the tag again and send SIGHUP. When the guest observes the configuration
   file opening, close peer 1 and reconnect it. The guest timestamps the reply
   sent just after the first TCP connect attempt. This bounds the attempt, not
   BGP establishment. Both non-stock runs in the guide started reconnecting before
   reload completion. Their lowest samples came later, during reinstallation.
4. Stop rustbgpd, check that the table drains, then restart it without rebooting.
   After restoration, replay an hour of path changes, withdrawals and restores
   on peer 1 (25 events per second plus six bursts, 186,188 UPDATEs including restores).

`first_full_counts_s` measures elapsed time to the first pair of kernel dumps
with both expected counts, including polling. The load clock starts just before
the peers connect to the running daemon. The overlap clock starts just before
writing the second policy change, before SIGHUP and the peer reset. The restart
clock starts just before starting the stopped daemon. `clock_pairs_s` gives
each start and finish on the driver's monotonic clock, separate from guest UTC.

We checked counts only for one feed. With two,
we also checked prefixes and next hops. After peer 1 dropped, one dump had the
right counts but 22,571 IPv6 routes still used peer 1. The next dump and all ten
settled checks matched.

We excluded an earlier 3 GiB run: the harness expected one completed reload after
two signals and timed out. We corrected the check and ran that size once more.
The same check affected 2.5 GiB, but the kernel independently recorded the kill.
We did not repeat either smaller size.
