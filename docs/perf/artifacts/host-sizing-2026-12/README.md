# Host sizing measurements, December 2026

[Size a host](../../../how-to/size-a-host.md) uses this local campaign.
[comparison.json](comparison.json) contains the paired summaries, predictions and separate limit checks.

## What ran

- 2026-12-28, rustbgpd 0.90.4 at `1e71aa272a896263c8b01c92e47730b6e1a89852`, locked release build with
  jemalloc, Rust 1.101.0. Linux 7.0 x86-64, Threadripper 7970X, 32 physical cores, 125 GiB RAM. Other
  Rust builds, virtual routers, databases and web services shared the host. Treat differences below
  roughly 20% in elapsed time as noise.
- Two fresh daemon processes per case, one at a time. Each daemon had four CPUs on separate physical
  cores by affinity unless noted, default worker count and its own cgroup v2 scope with swap disabled.
  The launcher shell shared the scope. The loopback BGP clients ran outside it. No kernel forwarding,
  validation feeds, monitoring clients beyond scrapes, dumps or checkpoints.
- The local driver used the [reload scenario
  generator](../../../../bench/scale/reloadstall/gen-scenario.py) for exchanges without lists, [BGP
  framing](../../../../tests/interop/daemon-comparison/wire.py) and the [scope
  reader](../../../../bench/scale/cgroup-memory.sh). Messages fit 4,096 bytes. One shared export policy
  added a community. In synthetic runs, exchange members sent disjoint equal slices (within one route)
  with one-AS paths. The reflector's single sender used empty paths.

## Reading the calibration rows

The suffix counts routes except where noted. Use differences of the same column, not the totals, for
incremental cost. Live allocation comes from `jemalloc_allocated_bytes`. Small differences include
allocator and scrape noise.

- `zero`: two IPv4 sessions without routes. `v4`, `v6`, `vpn`, `evpn`, `flow`: one sender and one
  receiver, IPv4 /24, IPv6 /64, VPNv4 /24 with one route target, EVPN type 5 IPv4 /24, or IPv4 FlowSpec
  destination /24 plus TCP with a zero traffic rate. `add` sends two path IDs with identical attributes
  per IPv4 prefix from one source. Every client negotiates Add-Path in both directions.
- `reject`: deny all IPv4 input and raise the diagnostic retention cap to fit. `retain`: accept and keep
  pre-policy input. `refresh`: measure after negotiated Enhanced Route Refresh begins with all routes
  still stale, before ending it without replay. Check the matching retention or stale gauge against the
  input count.
- `unique`: vary how many of 100,000 IPv4 routes carry a distinct community, one UPDATE each. `clients`:
  vary total sessions at 20,000 IPv4 routes. `private`: vary the number of distinct additional export
  policies on 12 sessions at 20,000 routes. `*fan`: vary total sessions at 20,000 keys in the named
  family.
- `rszero` and `rs`: 24 exchange members, zero or the stated number of IPv4 routes. `rsbase` and `list`:
  10 members with 20,000 routes, no lists or the stated total entries in per-member `.rpol` import
  prefix sets, including unannounced entries.
- `events`: announce and withdraw one IPv4 prefix in turn. At 5,000 events the ring held 4,096. Changes
  include processing the updates, not just event storage. `config`: vary the description of one
  administratively disabled neighbor and reload. Measure regular files, not filesystem blocks. All
  neighbors stayed disabled.

## Synthetic predictions and measurements

Before running the six synthetic examples, we estimated load-end cgroup MiB from the calibration means. Start at
`zero`, add the change per session between 10 and 150 clients, then add each family's increase over
`zero` per 100,000 keys. For `add`, `evpn` and `flow`, add the per-receiver difference from two to eight
sessions, less the fixed session cost, scaled by table size. For exchanges, start at `rszero`, adjust
from 24 sessions, use the 200,000-route slope and add the list cost over `rsbase`. The predicted peak
was 1.5 times predicted load-end memory. Across these examples, measured load-end memory ranged from 4%
below to 25% above the prediction. Peaks ranged from 26% below to 15% above. This is separate from
adding headroom to **observed peaks** in the guide.

- `ix`: 30 members and 100,000 routes. `irr`: 150 members and 400,000 routes, one matching prefix-list
  entry per route. Both reloads changed export, not the lists.
- `dual`: 50 clients, 1 million IPv4 and 230,000 IPv6 routes. `two`: four clients, two paths for 1
  million IPv4 prefixes. `fabric`: eight clients, 100,000 EVPN routes. `rules`: six sessions, 10,000
  received FlowSpec rules, not local injections.

For the main pairs (14 GiB ceiling), start load timing at connection setup after daemon startup. Check
each client's announcement count and the selected table size. After 1.5 seconds quiet, change the export
community and time SIGHUP through both reload completion and reannouncement to all receivers. Timings
include client processing. Count announcements, not distinct wire identities. Restart the first sender
without graceful restart, wait for its routes to leave, reconnect and restore the count. Reconnect the
last client with a 2 KiB receive buffer request, pause reads for 1.5 seconds, require a positive TCP
send queue, then drain the replay. This tests brief backpressure, not prolonged isolation or sustained
churn.

Reset the scope's `memory.peak` on one open descriptor and the process RSS high-water mark before each
phase. End samples follow about 0.4 seconds of settling except for the stated quiet and paused
intervals. They are not long-term plateaus. The separate pre-stop peak covers startup through drain. RSS
can include shared pages charged to another cgroup. The scope also charges kernel buffers and file
cache. Do not add RSS to the scope peak.

The synthetic CPU sweep adds pairs on one, two and eight cores through reload (4 GiB limit). Separate
four-core cap checks repeat the sequence. The small exchange logged nothing during either 65-second
idle check. Log totals cover startup through drain at info level in JSON, before collector overhead.
At 64 MiB both small-exchange loads ended in a kernel OOM kill. No other measured run failed.

## Archived routes

The guide uses `collector 2021-10-04` in place of the synthetic `dual`, `two` and `irr` results.
We used the [MRT reader](../../../../tests/interop/real-routes/archive.py) with a public route collector's
table of October 4, 2021. We substituted lab next hops and packed prefixes with matching attributes.
The same phase, resource and cap columns apply. `attrSets` gives both idle readings of
`bgp_rib_attr_intern_global_size`. Counts cover accepted paths and distinct selected prefixes.

- `dual`: one of 50 clients sent 877,793 IPv4 and 132,937 IPv6 routes from one network, excluding
  386 routes with AS sets. `control` kept the prefixes, order and input batches but used one attribute
  set per family. With archived attributes the higher cgroup peak rose from 1,046 to 1,717 MiB.
- `solo`: the same feed over one eBGP session, no clients. Reload changed export policy but sent
  nothing. The run ended after the sender returned. There was no receiver to pause.
- `two`: one of four clients sent that IPv4 view and a second network's 866,536 IPv4 routes (268 AS
  sets excluded) under separate Add-Path IDs. Of 877,822 prefixes, 866,507 had both paths.
- `irr`: the first 400,000 IPv4 attribute blocks from the first view, one UPDATE per synthetic /24.
  We prepended each member's AS, set its next hop and removed AS sets, well-known communities and
  iBGP-only attributes. The original per-member import lists still matched every route.

SHA-256 of `comparison.json`: `6cb6aac40cf5052568f768dd1625947caef7bde054df5a5a6dae5463ea4e816b`.
