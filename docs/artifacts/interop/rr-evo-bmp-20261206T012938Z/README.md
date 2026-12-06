# cJunos Evolved route-reflector comparison receipt

HISTORICAL — local lab run completed 2026-12-06 at 01:33:50 UTC.

A cJunos Evolved 25.2R1.8-EVO route reflector and rustbgpd 0.85.0 (main at
`521efd5ff`) reflected the same iBGP routes to the same GoBGP 4.10.0
observer. Both exported post-policy Adj-RIB-Out BMP (RFC 8671, O=1 L=1) to a
raw sink. `rbgp diff snapshot from-bmp` converted each capture and
`rbgp diff snapshots` compared them. This repeats the
[vJunos-router 25.4R1.12 comparison](../rr-vjunos-bmp-20261205T210759Z/README.md)
with the same harness, route set and rustbgpd configuration; only the
incumbent changed.

## Shape

- cJunos Evolved ran as containerlab kind `juniper_cjunosevolved` in the
  PTX10002-36QDD (BX) mode, from the vendor image loaded unmodified. BGP and
  BMP ran on `et-0/0/0` on the lab data bridge.
- Two GoBGP 4.10.0 originators announced 375 routes for 300 prefixes: 200
  IPv4 unicast and 100 IPv6 unicast, carried over IPv4 sessions. Routes vary
  in ORIGIN, AS_PATH length, MED, LOCAL_PREF, communities and large
  communities.
- 75 prefixes came from both originators and differed in one decision step:
  higher LOCAL_PREF, shorter AS_PATH, lower MED from the same neighbor AS, or
  a full tie decided by the lower BGP identifier.
- Both reflectors used AS 65001, cluster ID 192.0.2.1, distinct router IDs,
  and no Add-Path. Every client was a reflector client.
- Both originators rejected every route from the reflectors on import, so
  each kept advertising its own paths. Before each comparison, the driver
  confirmed that all 375 announcements, with their AS_PATH, MED and
  LOCAL_PREF, were in each reflector's input: the originators' Adj-RIB-Out
  toward cJunos Evolved and rustbgpd's Adj-RIB-In. Both candidates of every
  contested prefix were present in every phase.
- The checker required each converted snapshot to hold all 300 prefixes, each
  with the expected winner's NEXT_HOP and ORIGINATOR_ID and a one-entry
  CLUSTER_LIST.

## Results

| Phase | rustbgpd change | `rbgp diff snapshots` | Routes |
| --- | --- | --- | --- |
| Equal | none | exit 0, in sync | 300 matched (200 IPv4, 100 IPv6) |
| Cluster | `cluster_id = "192.0.2.2"` | exit 1, divergent | 300 attribute-changed; the only delta is CLUSTER_LIST `192.0.2.1` → `192.0.2.2`, ORIGINATOR_ID unchanged |
| Community | export policy adds `65000:9999` toward the observer | exit 1, divergent | 300 attribute-changed; the only delta is the added community |

The equal run found no difference in best-path choice, NEXT_HOP, ORIGIN,
AS_PATH, MED, LOCAL_PREF, communities, large communities, ORIGINATOR_ID or
CLUSTER_LIST. Each control changed one setting on rustbgpd only, and the
comparison reported that attribute on every route and nothing else. The driver
and the topology cleanup both exited 0.

A probe run of the same harness at 01:21:37 UTC recorded the cJunos Evolved
BMP stream: one Initiation, Peer Up for each of the three clients with both
OPENs, 720 route-monitoring messages, all with peer flags `0x50` (O=1, L=1,
V=0), and End-of-RIB for IPv4 and IPv6 unicast toward every client. It held
no pre-policy messages and no Peer Down. The OPENs in each Peer Up negotiated
IPv4 and IPv6 unicast, and End-of-RIB arrived without graceful restart
configured. `from-bmp` accepted the capture, and the candidate check passed.
The BGP and BMP configuration is the vJunos one with `et-0/0/0` in place of
`ge-0/0/0`, including `route-monitoring { rib-out { post-policy; } }`.

## Provenance

The [result](result.json) records the harness commit, rustbgpd source ID,
image and binary hashes, the cJunos Evolved BMP Initiation strings, boot
times, per-family summaries, the first difference of each control,
candidate, capture and snapshot checks, and the probe's message counts and
negotiated families. Raw BMP captures, daemon logs and the cJunos Evolved
image are not stored here.

The probe ran on the harness changes before they were committed; its Junos
configuration lacked only `system services ssh`, added afterwards so the
image's `cli` wrapper can reach the CLI for `show version`. cJunos Evolved
reached its BMP Initiation about 3.6 minutes after deploy in both runs.
`show bgp summary` prints a missing `BGP` license warning; sessions,
reflection and BMP ran regardless.

The [topology](../../../../tests/interop/rr-vjunos-bmp-trial.clab.yml),
[driver](../../../../tests/interop/scripts/test-rr-vjunos-bmp-trial.sh) with
`INCUMBENT=evo`, [Junos configuration](../../../../tests/interop/configs/evo-rr-bmp.conf)
and [checker](../../../../tests/interop/scripts/check-rr-vjunos-bmp-trial.py)
reproduce the run with an operator-supplied image.

## Scope

This shows that, for this route set and these settings, cJunos Evolved
25.2R1.8-EVO and rustbgpd 0.85.0 advertised identical post-policy
Adj-RIB-Out views to a reflector client, and that the comparison detects a
one-attribute change on every route. It covers one Junos Evolved release in
one emulated platform, run locally and not in hosted CI, in steady state
only. It does not cover other releases or hardware, non-client iBGP or eBGP
peers, Add-Path, ORR, VPN, EVPN or FlowSpec families, IPv6 transport
sessions, withdrawals and churn, graceful restart, or scale.
