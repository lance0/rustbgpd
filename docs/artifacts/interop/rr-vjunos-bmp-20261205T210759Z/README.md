# vJunos-router route-reflector comparison receipt

HISTORICAL — local lab run completed 2026-12-05 at 21:10:19 UTC.

A vJunos-router 25.4R1.12 route reflector and rustbgpd 0.85.0 reflected the
same iBGP routes to the same GoBGP 4.10.0 observer. Both exported post-policy
Adj-RIB-Out BMP (RFC 8671, O=1 L=1) to a raw sink. `rbgp diff snapshot from-bmp`
converted each capture and `rbgp diff snapshots` compared them.

## Shape

- Two GoBGP 4.10.0 originators announced 375 routes for 300 prefixes: 200
  IPv4 unicast and 100 IPv6 unicast, carried over IPv4 sessions. Routes vary
  in ORIGIN, AS_PATH length, MED, LOCAL_PREF, communities and large
  communities.
- 75 prefixes came from both originators and differed in one decision step:
  higher LOCAL_PREF, shorter AS_PATH, lower MED from the same neighbor AS, or
  a full tie decided by the lower BGP identifier.
- Both reflectors used AS 65001, cluster ID 192.0.2.1, distinct router IDs,
  and no Add-Path. Every client was a reflector client. BGP and BMP ran on a
  data bridge, on vJunos `ge-0/0/0`.
- Both originators rejected every route from the reflectors on import, so
  each kept advertising its own paths. Before each comparison, the driver
  confirmed that all 375 announcements, with their AS_PATH, MED and
  LOCAL_PREF, were in each reflector's input: the originators' Adj-RIB-Out
  toward vJunos and rustbgpd's Adj-RIB-In. Both candidates of every contested
  prefix were present in every phase.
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

A probe run of the same harness at 21:03:12 UTC recorded the vJunos BMP
stream: one Initiation, Peer Up for each of the three clients with both OPENs,
719 route-monitoring messages, all with peer flags `0x50` (O=1, L=1, V=0),
and End-of-RIB for IPv4 and IPv6 unicast toward every client. It held no
pre-policy messages and no Peer Down. vJunos sent its End-of-RIB markers
without graceful restart. `from-bmp` accepted the capture, and the candidate
check passed.

## Provenance

The [result](result.json) records the harness commit, rustbgpd source ID,
image and binary hashes, the vJunos BMP Initiation strings, per-family
summaries, the first difference of each control, candidate, capture and
snapshot checks, and the probe's message counts. Raw BMP captures, daemon logs and the vJunos
image are not stored here.

The vJunos-router image was built locally with vrnetlab. The lab host has an
AMD processor, so the image's outer-VM boot check was changed to count `svm`
as well as `vmx`, as the [trial guide](../../../../tests/interop/scripts/rr-vjunos-bmp-trial.md#amd-hosts)
describes. Junos itself and its configuration were not modified.

The [topology](../../../../tests/interop/rr-vjunos-bmp-trial.clab.yml),
[driver](../../../../tests/interop/scripts/test-rr-vjunos-bmp-trial.sh) and
[checker](../../../../tests/interop/scripts/check-rr-vjunos-bmp-trial.py)
reproduce the run with an operator-supplied image.

## Scope

This shows that, for this route set and these settings, vJunos-router 25.4R1.12
and rustbgpd 0.85.0 advertised identical post-policy Adj-RIB-Out views to a
reflector client, and that the comparison detects a one-attribute change on
every route. It does not cover other Junos releases or platforms, non-client
iBGP or eBGP peers, Add-Path, ORR, VPN, EVPN or FlowSpec families, IPv6
transport sessions, withdrawals and churn, graceful restart, or scale.
