# vJunos-router route-reflector churn receipt

HISTORICAL — local lab run completed 2026-12-19 at 22:09 UTC.

A vJunos-router 25.4R1.12 route reflector and a rustbgpd development build
(commit `63afebc2971ad6d76fbd368435fcef671671165a`) reflected the same iBGP
routes to the same GoBGP 4.10.0 observer while routes were withdrawn,
re-announced, re-won and reset. Both exported post-policy Adj-RIB-Out BMP
(RFC 8671, O=1 L=1) to a raw sink. After each settled state, `rbgp diff
snapshot from-bmp` converted each capture and `rbgp diff snapshots` compared
them. This is a local, operator-run lab and is not part of hosted CI.

## Shape

- Two GoBGP 4.10.0 originators announced 375 routes for 300 prefixes: 200 IPv4
  unicast and 100 IPv6 unicast, carried over IPv4 sessions. The route set and
  decision cases match the steady-state trial.
- Both reflectors used AS 65001, cluster ID 192.0.2.1, distinct router IDs,
  and no Add-Path. Every client was a reflector client. BGP and BMP ran on the
  data bridge, on vJunos `ge-0/0/0`. Both originators rejected reflected
  routes on import.
- Before each comparison the driver checked the originators' Adj-RIB-Out and
  rustbgpd's received input against the expected churn state. The candidate
  check ran for every settled comparison, including `churn-mark` in the
  withdrawn state. In the reset-down phase, originator 1's sessions were
  disabled and only originator 2's candidates were checked; both snapshots
  proved originator 1's routes were gone.
- A state was settled only after both BMP snapshots matched the expected
  routes and winners, then the active connections emitted no new
  route-monitoring message for three consecutive one-second polls, within a
  120-second deadline; the deadline was checked again before accepting the
  phase. Statistics messages did not reset the quiet interval. A newer main
  BMP connection than the expected one fails the phase at once. Each churn
  transition required the expected route count or winner counts to differ
  from the previous state.

## Results

| Phase | Churn action | `rbgp diff snapshots` | Routes | Winners (orig1 / orig2) | Settlement |
| --- | --- | --- | --- | --- | --- |
| Baseline | none | exit 0, in sync | 300 matched | 187 / 113 | 5 attempts, 3 quiet polls |
| Withdraw | originator 1 withdrew 12 prefixes (6 IPv4, 6 IPv6) | exit 0, in sync | 296 matched | 179 / 117 | 4 attempts, 3 quiet polls |
| Churn mark | rustbgpd added `65000:9999` to `198.18.2.0/24` only | exit 1, divergent | 295 matched, 1 attribute-changed | 179 / 117 | 4 attempts, 3 quiet polls |
| Withdrawn after control | rustbgpd restarted with the equal configuration and settled before re-announce | exit 0, in sync | 296 matched | 179 / 117 | 4 attempts, 3 quiet polls |
| Re-announce | originator 1 re-announced the 12 prefixes | exit 0, in sync | 300 matched | 187 / 113 | 4 attempts, 3 quiet polls |
| Flip | originator 1 raised LOCAL_PREF to 300 on 8 contested prefixes (4 IPv4, 4 IPv6) | exit 0, in sync | 300 matched | 195 / 105 | 4 attempts, 3 quiet polls |
| Reset down | originator 1 disabled its sessions to both reflectors | exit 0, in sync | 150 matched | 0 / 150 | 4 attempts, 3 quiet polls |
| Reset up | originator 1 re-enabled both sessions | exit 0, in sync | 300 matched | 195 / 105 | 4 attempts, 3 quiet polls |

The withdraw phase removed four uncontested prefixes and moved four contested
winners to originator 2. The reconnect phase re-established rustbgpd's table
on BMP connection 2 and matched the withdrawn state before re-announcing. The
flip changed eight contested winners without changing the 300-prefix count.
Reset-down left only originator 2's 150 prefixes; reset-up restored the
flipped 300-prefix table.

The negative control changed exactly one row: its only delta was the added
community on `198.18.2.0/24`; the other 295 routes matched. Every in-sync phase
matched all routes after a verified change in the expected route count or
winner counts, except the deliberate reconnect settle in the unchanged
withdrawn state.

## Provenance

The [result](result.json) records the harness commit, the separate
`from-bmp --neighbor` selected-peer statistics fix commit it is based on, the
rustbgpd source ID, image and binary hashes, the vJunos BMP Initiation
strings, per-phase captures, candidate checks, snapshots, state changes, and
the negative control row. Raw BMP captures, daemon logs and the vJunos image
are not stored here. The daemon reports version `0.88.0`; this is a
development build (commit `63afebc2971ad6d76fbd368435fcef671671165a`), not a
released version.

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
and the rustbgpd development build (commit
`63afebc2971ad6d76fbd368435fcef671671165a`) advertised identical post-policy
Adj-RIB-Out views to a reflector client after this withdrawal, re-announcement,
winner flip and originator session reset sequence, with a reconnect settle
after the negative control, and that the comparison reports the single-row
negative control exactly. It does not cover other Junos releases or platforms,
non-client iBGP or eBGP peers, Add-Path, ORR, VPN, EVPN or FlowSpec families,
IPv6 transport sessions, graceful restart, or scale.
