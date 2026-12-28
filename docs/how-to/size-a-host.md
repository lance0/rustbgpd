# Size a host for rustbgpd

Start with the closest workload below, then test the memory limit with your own routes and policies before carrying live traffic.

> **Document class: CURRENT.**

## Choose a starting size

Reserve this memory **per daemon**, in addition to the OS and other services. Size each half of a redundant pair for failover.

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

## Adjust for your routes

Count received paths, not just winning prefixes. On the 50-client reflector, using 175,487 archived attribute sets instead of two shared sets for the same prefixes added **671 MiB** to the cgroup peak. Keeping 100,000 rejected routes for diagnostics took about 29 MiB above an empty session pair. The default cap is 1,024 rejects per peer.

Clients with the same export policy can share an outbound table. Distinct policies, Add-Path send, EVPN and FlowSpec can each add storage per receiver.

In the [calibration runs](../perf/artifacts/host-sizing-2026-12/README.md), 50,000 VPNv4 routes to one client peaked about 40 MiB above an empty session pair, and each additional client of 20,000 IPv4 routes held about 0.18 MiB. All routes shared their attributes, and export reloads were not included, so expect more. No reflector with 100 clients or a VPNv4 fleet was measured: start from the 50-client row and test.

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

- **Files:** Allow one socket per connected peer plus listeners, management clients, files and overlapping reconnects. The 150-member test used 176 open files at rest. rustbgpd raises its soft limit to the hard limit at startup. Check `process_open_fds` against `process_max_fds`.
- **Disk:** Start with 1 GiB free for [runtime state](deployment.md#persistent-state-on-disk) without dumps or checkpoints. Twenty config history entries for 150 inactive peers took about 1.1 MiB. Larger configs take more space. Recent route events stay in memory. Budget logs separately: one load and the changes above produced about 0.9 MiB at info level for 150 members. At one such cycle per day, predict about 0.9 MiB/day before other activity. Measure your own daily volume and set log retention.
- **Network:** Leave TCP autotuning on. With one receiver paused, the large exchange used about 2.5 MiB of socket memory. The 640 KiB writer budget per session excludes kernel buffers. Check the host's `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` limits.

## Check the running daemon

Check `MemoryCurrent` and `MemoryPeak` with `systemctl show rustbgpd`, or read `memory.current` and `memory.peak` in the container's cgroup. Compare them with `process_resident_memory_bytes`. At 64 MiB without swap, Linux killed the 30-member daemon during both loads. Check `oom_kill` in `memory.events` after an unexpected restart. Exit 137 alone does not establish the cause.

Recheck after adding peers, enabling path retention, changing filters or upgrading. Watch `bgp_rib_prefixes` for accepted unicast paths, `bgp_rejected_routes_retained` for stored rejects and `bgp_rib_attr_intern_global_size` for attribute diversity. If `bgp_peer_outbound_writer_bytes` stays high or `bgp_update_group_residue_entries` keeps growing, find the slow receiver before raising the limit. See [operations](../reference/operations.md) for metric scope and recovery steps.
