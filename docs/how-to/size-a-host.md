# Size a host for rustbgpd

Start with the closest workload below, then test the memory limit with your own routes and policies before carrying live traffic.

> **Document class: CURRENT.**

## Small routers with full Internet feeds

**Test a peer reconnect during a policy reload.** In both [VM runs](../perf/artifacts/small-vm-2027-01/README.md), we saw the least available memory while Linux reinstalled routes after that reconnect. With one feed, the lowest sample fell from 167 MiB on first load to 101 MiB during reinstallation.

| Full feeds | Installed IPv4 / IPv6 routes | RAM | Lowest sampled `MemAvailable` | Elapsed time to first kernel dump with both expected counts (load / reconnect during reload) |
|---:|---:|---:|---:|---:|
| 1 | 1,082,684 / 257,449 | 2 GiB | 101 MiB | 42 s / 84 s |
| 2 overlapping | 1,083,163 / 257,750 | 3 GiB | 125 MiB | 68 s / 104 s |

The load clock started just before the peers connected to the running daemon. The reconnect clock started just before we wrote the second policy change, **before SIGHUP or the peer reset**. Both times include polling and dumping the routes. Check next hops too: after one peer dropped, 22,571 IPv6 routes still pointed to the wrong peer in one dump despite the right count. The next dump matched.

These are **measured examples, not minimum requirements**. We ran development build `18eacfb2d1` in Debian 13 VMs on a shared host, with two vCPUs, no swap and one Linux routing table. RAM covers **the whole VM**, including kernel routes.

Both runs used [`ManageForeignRoutes=no`](../reference/configuration.md#hosts-that-run-systemd-networkd). With stock networkd, the 2 GiB VM restored the routes but hit zero available memory. Check whether other services rely on networkd managing foreign routes before changing it.

**Leave room above the sizes you test.** The lowest sample on the 2 GiB VM was only 1 MiB above our 100 MiB reserve. We aimed to sample every 50 ms, but gaps reached 5.8 seconds with one feed and 7.7 seconds with two. We could have missed a lower dip. At 1.5 GiB, the one-feed VM stalled during installation. At 2.5 GiB with two feeds, Linux killed rustbgpd during the reconnect test.

**Test a daemon restart without rebooting the host.** After the reconnect test, stop and start rustbgpd. Keep sampling `MemAvailable` until Linux has reinstalled both families and you have checked the next hops. Daemon RSS at rest excludes the kernel routes. If routes must stop forwarding, [withdraw the table and check both families](../reference/configuration.md#shutdown-and-table-retirement) before stopping rustbgpd. A full table can outlast the 90-second cleanup budget.

Both runs also included separate peer loss and return, a simple export policy reload and an hour of route changes. We did not test complex policies, more than two peers or VPN routes on these VMs.

## Choose a starting size

For route exchange **without installing routes in Linux**, reserve this memory **per daemon**, in addition to the OS and other services. Size each half of a redundant pair for failover.

| Workload (total sessions, including senders) | Measured peak: cgroup / process RSS | Starting memory limit |
|---|---:|---:|
| One full feed, no clients, 877,793 IPv4 and 132,937 IPv6 routes | 1,340 / 1,369 MiB | 2.5 GiB |
| Route server, 30 members, 100,000 IPv4 routes | 112 / 145 MiB | 256 MiB |
| Route server, 150 members, 400,000 IPv4 routes and 400,000 import list entries | 884 / 889 MiB | 1.5 GiB |
| Reflector, 50 clients, 877,793 IPv4 and 132,937 IPv6 routes | 1,717 / 1,575 MiB | 3 GiB |
| Reflector, 4 clients, 1,744,329 Add-Path paths for 877,822 IPv4 prefixes | 1,729 / 1,759 MiB | 3 GiB |
| EVPN reflector, 8 clients, 100,000 type 5 routes | 238 / 270 MiB | 512 MiB |
| FlowSpec controller, 6 sessions, 10,000 IPv4 rules from one peer | 68 / 102 MiB | 256 MiB |

The single feed and both unicast reflectors used a public route collector's table of October 4, 2021. **A current full table can be larger.** For comparison, a 0.88.0 daemon with a live feed of 1,104,967 IPv4 and 260,541 IPv6 routes and no clients held 838 MiB RSS at rest in December 2026. The 150-member exchange used attributes from that archive on synthetic prefixes. The other workloads were synthetic.

The [measurements](../perf/artifacts/host-sizing-2026-12/README.md) show the higher peak from two runs of rustbgpd 0.90.4 (`1e71aa272a`) on four cores on a shared Linux host. We tested load, idle, export policy reload, a sender restart and, where possible, one paused receiver. Each example also completed twice at its suggested limit without swap. We tested route exchange, not forwarding.

**CPU:** Start with two cores for a small exchange and four for the other examples. Only the synthetic exchanges ran on one, two, four and eight cores. Loading 150 members took about 1.4 seconds on one core and 0.9 seconds on four. Eight gave no clear gain. Reloads took about 0.9 seconds at all four settings.

The one-feed measurement **without kernel routes** predates private export for a sole neighbor.
When rustbgpd creates a session task, it checks both the configuration and
the peers it already manages. It skips the shared export table only if
there is no other configured or live neighbor, no other retained dynamic
peer and no configured or active dynamic range. A live neighbor counts
even before its configuration is published.

After you remove the other neighbors and ranges, a policy reload or a
reconnect can reuse the old task and its export mode. Restarting rustbgpd
creates a new task and repeats both checks.

## Size for many neighbors

These [0.90.4 measurements](../perf/artifacts/many-neighbors-2026-12/measurements.json) used real TCP sessions on loopback, not a full Internet feed. The daemon and test peers shared a 16-CPU, 32 GiB container without swap. Each row is one run. **The table shows daemon RSS, not a tested memory limit.** The container peak includes the receivers' own copies of the routes.

| rustbgpd 0.90.4 workload | Idle RSS (MiB) | Peak RSS (MiB) | Open files at rest |
|---|---:|---:|---:|
| Reflector, 1,000 static clients, 100,000 routes | 267 | 399 | 1,028 |
| Reflector, 2,000 static clients, 100,000 routes | 445 | 671 | 2,028 |
| Reflector, 1,000 dynamic clients, 100,000 routes | 255 | 393 | 1,028 |
| Reflector, 2,000 dynamic clients, 100,000 routes | 455 | 659 | 2,028 |
| Route server, 900 members, 1,800 sessions, 150,000 IPv4 routes | 493 | 756 | 1,826 |
| FlowSpec controller, 500 receivers, 2,000 IPv4 discard rules via API | 492 | 897 | 526 |

Each run included restarts, a policy change, adding and removing 200 static neighbors, slow readers, a flapping session and losing half or all connections. The reflectors had two additional static senders, one with 50,000 IPv4 routes and one with 50,000 IPv6 routes. All clients shared one export policy. The route server added a different community on import for each member. It did not use [control communities](../cookbook/route-server.md).

**Measure until the last receiver has its routes.** After a prepared restart of the 0.90.4 reflector with 2,000 dynamic clients, all 2,002 sessions were up in 1.69 seconds. The last table took 34.26 seconds (host load average 21.4). Only the two static senders advertised restart state. Dynamic clients received a Cease. Check `rbgp prepare-restart` for which neighbors can keep routes.

In that run, rustbgpd read the last End-of-RIB more than 32 seconds before it logged the end of [route selection deferral](../reference/configuration.md#graceful-restart-rfc-4724). It spent that time selecting and sending the held routes, not waiting for a dynamic client. Include a restart where the sources return before any configured client can end the wait. A test with the clients back first can miss this work.

Allow for monitoring traffic too. One scrape of the 0.90.4 reflector with 2,000 static clients returned 174,486 samples in 13.34 MB. It took 261 ms locally (host load average 22.8). Count established sessions with `bgp_peer_session_established`, not every distinct `peer` label. For example, locally injected FlowSpec rules use `peer="0.0.0.0"`.

## Adjust for your routes

Count received paths, not just winning prefixes. On the 50-client reflector, using 175,487 archived attribute sets instead of two shared sets for the same prefixes added **671 MiB** to the cgroup peak. Keeping 100,000 rejected routes for diagnostics took about 29 MiB above an empty session pair. The default cap is 1,024 rejects per peer.

With `[rpki] local_revalidation`, each session whose import policy depends on validation state keeps its pre-policy unicast input: 137–183 bytes per retained route in the October 2026 A/B (52.5–69.8 MiB for 400,400 routes, plus up to 68.7 MiB peak during a cache delta) ([receipt](../perf/rpki-local-revalidation-2026-10-13.md)).

Unicast clients with the same export policy can share an outbound table. Distinct policies, Add-Path send, EVPN and FlowSpec can each add storage per receiver.

For **FlowSpec**, count rules times receivers. In separate 0.90.4 runs, injecting 2,000 IPv4 discard rules added 160, 321, 647 and 1,296 MiB of live allocation at 250, 500, 1,000 and 2,000 receivers. We subtracted `jemalloc_allocated_bytes` with the same connections open but no rules. These rules had just one destination prefix. More complex rules can cost more. The difference excludes idle session memory, kernel buffers and reload peaks.

In the [0.90.4 calibration runs](../perf/artifacts/host-sizing-2026-12/README.md), 50,000 VPNv4 routes to one client peaked about 40 MiB above an empty session pair. Each additional client of 20,000 IPv4 routes held about 0.18 MiB. All routes shared their attributes. These runs did not include export reloads. Do not use that per-client figure for a VPNv4 fleet or a full Internet table. For a full-table reflector, start from the 50-client row and test.

**A large VPN table can delay unrelated unicast routes.** Change one client's export policy at a time during a quiet hour. For very large VPN tables, consider separate reflectors to keep those delays away from other traffic.

The table shows the longest wait for an unrelated IPv4 update, taking the higher of VPNv4 and VPNv6 at each size. These are [observations](../perf/artifacts/vpn-reflector-2027-01/README.md), not limits: one run per family and size on a shared host, eight daemon workers, four clients and one path per route.

| VPN routes | Fourth client joins | Slow client catches up | One client's export policy changes |
|---|---:|---:|---:|
| 50,000 | 34 ms | 28 ms | 136 ms |
| 200,000 | 152 ms | 144 ms | 826 ms |
| 500,000 | 441 ms | 432 ms | 2,805 ms |

Before labeled unicast joins used pages, the longest wait when the fourth client joined with 200,000 routes was 228 ms for IPv4 and 248 ms for IPv6. Those numbers do not measure the paged path.

Replay your busiest day, including a reload and a large peer reconnect. Check both the service's memory group (cgroup), which includes TCP buffers, and the process's resident memory (RSS), which can include shared pages charged elsewhere. Use this planning rule, not a guarantee:

**Starting limit = 1.5 × the larger of peak cgroup memory and peak RSS.** Round up.

For the 50-client reflector, the cgroup held about 963 MiB at rest but peaked at 1,717 MiB during reload. Allowing 50% extra gives about 2,576 MiB. Round up to 3 GiB.

## Set the service limits

For that reflector, put this in a systemd drop-in with `systemctl edit rustbgpd`:

```ini
[Service]
MemoryMax=3G
MemorySwapMax=0
LimitNOFILE=65536:524288
```

For Docker, add `--memory=3g --memory-swap=3g --ulimit nofile=65536:524288` to the [container command](deployment.md). Equal memory and memory-plus-swap limits disable swap. Neither shipped example sets a memory cap. The native service inherits file limits. The container example already sets the file limits above.

- **Files:** Allow one socket per connected peer plus listeners, management clients, files and overlapping reconnects. The 0.90.4 tests used 176 open files at rest for the 150-member exchange and 2,028 for the 2,000-client reflector with two senders. rustbgpd tries to raise its soft limit to the hard limit at startup. Check `process_open_fds` against `process_max_fds` while you can still scrape the daemon.
- **Disk:** Start with 1 GiB free for [runtime state](deployment.md#persistent-state-on-disk) without dumps or checkpoints. Twenty config history entries for 150 inactive peers took about 1.1 MiB. Larger configs take more space. Recent route events stay in memory. Budget logs separately: one load and the changes above produced about 0.9 MiB at info level for 150 members. At one such cycle per day, predict about 0.9 MiB/day before other activity. Measure your own daily volume and set log retention.
- **Network:** Leave TCP autotuning on. With one receiver paused, the large exchange used about 2.5 MiB of socket memory. The 640 KiB writer budget per session excludes kernel buffers. Check the host's `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` limits.

## Plan for simultaneous connections on Linux

The native systemd unit sets none of these kernel limits. Check the network namespace that carries BGP. Test a restart with all peers trying to connect at once, not just steady traffic.

- **Listen queue:** rustbgpd 0.90.4 requests a backlog of 1,024. Set `net.core.somaxconn` to at least that to avoid a lower cap. A higher value alone cannot enlarge the daemon's queue. Check `nstat -az TcpExtListenOverflows TcpExtListenDrops` before and after a burst. A drop can mean a retry, not a lost BGP session.
- **Neighbor cache:** Count directly connected next hops, including other traffic. Routed peers can share a gateway. Check `ip neigh` and `net.ipv4.neigh.default.gc_thresh1`, `gc_thresh2` and `gc_thresh3` (also `net.ipv6.neigh.default` for IPv6). Leave the hard threshold above the busiest on-link population, with room for churn. Keep the lower thresholds in order.
- **Connection tracking:** If the firewall tracks BGP, compare `net.netfilter.nf_conntrack_count` with `net.netfilter.nf_conntrack_max`. Budget for other traffic and old flows that survive a reconnect. Check kernel logs for a full table before changing BGP timers.

In separate 0.90.4 tests with 250 static reflector clients and two senders:

- With both file limits at 80, only 54 sessions were up after four seconds. The BGP and management listeners logged `Too many open files` and backed off. `rbgp doctor` could not finish within 40 seconds.
- With `somaxconn=1`, Linux counted 980 listen drops. All tables eventually arrived, but that took 110 seconds instead of 0.44 seconds (host load averages 14.5 and 23.3). The daemon did not report the kernel queue overflow.
- With all three values of `tcp_rmem` and `tcp_wmem` at 4,096 bytes, all tables still arrived. This short loopback path does not tell you how much buffering a WAN needs.

A failed local TCP probe does not prove a bind failure. In a Linux 6.8 guest with 192 directly connected IPv4 neighbors, rustbgpd 0.90.4 established 63 sessions with neighbor thresholds of 8/32/64. In a separate test with connection tracking capped at 64, it established 64. Both times even local HTTP requests timed out. `rbgp neighbor` still worked over the Unix socket. The kernel log identified `neighbor table overflow` or `nf_conntrack: table full`; the daemon did not. With thresholds of 128/512/1,024 and a tracking limit of 4,096, all 192 connected.

Check `nstat -az TcpExtTCPMemoryPressures TcpExtTCPRcvQDrop` and `/proc/net/sockstat` for TCP memory pressure. In the same 0.90.4 guest setup with `net.ipv4.tcp_mem` reduced to 4/8/16 pages and 256 other connections holding unread data, all 192 peers connected but the metrics scrape timed out partway through. The kernel counted memory pressure and receive queue drops. These counters cover other connections too.

For dynamic ranges, set `dynamic_neighbor_limit` under `[global]`. The default is 100. Count all ranges together and leave room for retained neighbors. The 0.90.4 reflector with 2,000 dynamic clients had a limit of 2,128 and 128 free slots. Watch `bgp_dynamic_neighbor_slots_headroom`.

## Check the running daemon

Check `MemoryCurrent` and `MemoryPeak` with `systemctl show rustbgpd`, or read `memory.current` and `memory.peak` in the container's cgroup. Compare them with `process_resident_memory_bytes`. At 64 MiB without swap, Linux killed the 30-member daemon during both loads. Check `oom_kill` in `memory.events` after an unexpected restart. Exit 137 alone does not establish the cause.

Recheck after adding peers, enabling path retention, changing filters or upgrading. Watch `bgp_rib_prefixes` for accepted unicast paths, `bgp_rejected_routes_retained` for stored rejects and `bgp_rib_attr_intern_global_size` for attribute diversity. If `bgp_peer_outbound_writer_bytes` stays high or `bgp_update_group_residue_entries` keeps growing, find the slow receiver before raising the limit. See [operations](../reference/operations.md) for metric scope and recovery steps.
