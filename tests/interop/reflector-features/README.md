# What reflector clients receive

Compare real rustbgpd sessions with a Python model of each client's table.
The [daemon comparison](../daemon-comparison/README.md) covers single-reflector
histories, including ordinary Add-Path, topology changes and session recovery.
This lab adds paired and hierarchical reflectors and feature combinations.

On Linux with TCP-AO, TCP MD5, Docker and Python 3.11+, load `python:3-slim`
and `bird:v2.20.1-m104`. Run from the repository root:

```sh
cargo build --locked --release --bin rustbgpd --bin rbgp
lab=tests/interop/reflector-features/run.sh
"$lab"
"$lab" --only clusters targets --seed 42000 --count 3
```

`LANE` selects an unused internal `10.88.LANE.0/24` (1–99, default 77).
Nothing publishes a port. The clients use NET_ADMIN inside the lab only.
`--count` repeats each selected scenario with consecutive seeds; `clusters`
runs three networks per repetition. A failed run prints its scenario and seed.

- `clusters`: shared and distinct clusters, two levels, loop checks, loss
  and return. `reference` checks first-hop loop handling separately on BIRD.
- `positions`: shared and missing ORR positions, changed costs, Add-Path
  limits and export policy. `targets`: VPN membership changes across two RRs.
- `hops`, `opaque`, `filters`: next-hop policy and negotiation, BGP-LS and
  SRv6 bytes, conditional exports, client prefix filters and outbound limits.
- `overlap`: remove and restore an export denial over a narrower permit.
  Compare two receivers, including routes with no communities and with `0:0`.
- `replay`: plain and enhanced refresh, GR and LLGR for the ten families
  in the shared wire codec. `pressure`: two readers beside a paused client.
- `siblings`: compare advertised routes and wire path IDs for two clients
  with the same send limit. Only one negotiates Add-Path and LLGR. Change
  the winner, withdraw a sibling and compare best-path events. Lose the
  source with and without LLGR and check both promotion and expiry.
- `refresh_paths`: replay a capped Add-Path table before and after reconnect,
  replace and withdraw in one write, and omit a route at enhanced refresh
  without GR.
- `fanout`: replay 2,000 path IDs for one prefix to a returning client,
  then withdraw just one.
- `retained`: compare per-family stale counts with a receiver when IPv4
  finishes first and IPv6 waits for End-of-RIB or expires.
- `scalars`: match and write zero MED and local preference. Remove one
  route target without losing a second target or origin validation state.
- `keys`: MD5 replacement, TCP-AO rollover and single-hop BFD.
- `traffic`: count UDP echoes across maintenance of one of two reflectors.
  Check Restart State on the second OPEN after the first peer finishes replay.
  Two exits echo their identities. A plain-GR client retains the preferred
  route on prepared restart and switches to the twin's exit on Cease.
  Only clients forward packets. TCP-AO deliberately logs `awaiting_peer`
  before the peer adopts the successor.

Each named control must disagree with the observed result when a rule is
removed or reversed in the model. Tables preserve duplicate paths, not hop-local
path IDs. Silence between updates can miss late changes. This is not a scale test.
