# Interop Test Results

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Tracks interop validation against real BGP implementations. Updated with
every milestone. "Tested" means validated by a documented containerlab
or privileged-netns procedure, not "someone tried it once." Hosted-CI and
manual-only rows are called out explicitly.

> For the end-to-end install + lifecycle walkthrough (containerlab
> quick-start with `m0-frr.clab.yml` is in there), see
> [`deployment.md`](how-to/deployment.md).

> For the consolidated operator-facing proof index that rolls interop,
> dataplane, benchmark, memory, and soak receipts together, see
> [`operational-proof.md`](operational-proof.md).

## Tested clients

The [test matrix](#test-matrix) lists versions by lab. Dated observations
and linked captures describe the versions used in those runs. M92 and M103
keep their original GoBGP and BIRD versions for comparison. M100 keeps BIRD
2.19.2 and the released rustbgpd receiver beside the current build.

| Local check (2026-12-27) | Result |
|---|---|
| GoBGP 4.12.0 | M75 created and deleted a VRF with default RTC membership present. M79 propagated a label-only change. The reflector set Partial on unknown transitive attribute 241. The route server left it clear. |
| BIRD 2.20.1 and 3.4.1 | BIRD 2 stopped applying a provider set omitted from a replacement RTR cache. BIRD 3 still returned different paths in the `secondary on` refresh and reload cases. |
| FRR 10.7.1, OpenBGPD 9.3, BIRD 3.4.1, GoBGP 4.12.0 and rustbgpd 0.90.4 | In [M105](../tests/interop/m105-live-as-set/README.md), all accepted the ordinary route. Only GoBGP installed the AS_SET route. |
| GoBGP 4.12.0 as an SRv6 receiver | M111 and M112 passed announcement and withdrawal checks. The September captures below used 3.37.0. |
| Nokia SR Linux 26.7.2 | M82, M119, M120 and M123 passed locally. M120 checks each managed IRB entry against the advertised MAC, VLAN and tunnel destination. |
| FastNetMon Community 1.2.10 | M126 passed all 92 bridge checks with the Debian 12 package, including both address families and restart recovery. |
| Prometheus 3.17.0 and Grafana 13.4.1 | The [monitoring lab](../tests/interop/monitoring/) replayed 63 alert rules and checked the dashboard queries. |

See [Older BGP neighbors](reference/older-neighbors.md) for the manual
route-server and reflector tests with FRR, BIRD, GoBGP, OpenBGPD and
ExaBGP, including release-specific configuration limits.

On 2026-12-27 we ran rustbgpd 0.90.4 (`0069a91b9`) on one Ethernet
segment with Nokia SR Linux 25.10.1 (7220 IXR-D2L), cJunos Evolved
25.2R1.8-EVO (PTX10002-36QDD) and FRR 10.7.1. These are control-plane
observations from simulated routers, not forwarding, scale or platform
certification. The [stability inventory](reference/stability.md) still applies.

Run the [route server](../tests/interop/scripts/test-vendor-rs.sh) and
[reflector](../tests/interop/scripts/test-vendor-rr.sh) scripts separately
from the repository root with Bash. They need Linux/KVM, Docker, containerlab
(tested with 0.74.3), Python 3, TShark and matching `rustbgpd` and `rbgp`
binaries in `target/debug` or `CLIENT_BIN`. Supply licensed local images
(`SRL_IMAGE` and `EVO_IMAGE` override the defaults); missing images or KVM
produce `SKIP`. Junos reported BGP and L3 VPN license warnings. Use the
disposable authentication strings only on an isolated lab network.

The [topology](../tests/interop/vendor-clients.clab.yml) puts rustbgpd at
`.1`, SR Linux at `.2`, Junos at `.3`, FRR at `.4` and a
[fixed UPDATE source](../tests/interop/scripts/vendor_stimulus.py) at `.5`
on `10.203.71.0/24` (server) or `10.203.72.0/24` (reflector). The scripts
print a private evidence directory holding the capture, decoded controls,
event times, client tables and logs. Keep it private: it includes lab
configuration and router diagnostics.

### Sessions and routes

| Input | Observation | Protocol boundary |
|---|---|---|
| Four-octet ASNs, hold 30 vs 45 seconds | All three clients established with a 30-second hold; rustbgpd used 10-second keepalives. | RFC 6793 §4, RFC 4271 §§4.2, 10 |
| Extended Message and enhanced refresh offered by rustbgpd | FRR offered both; SR Linux and Junos offered ordinary refresh only. The negotiated send limits were 65,535 vs 4,096 bytes. No oversized UPDATE was sent. | RFC 8654 §3, RFC 7313 §§3–4 |
| TCP authentication | MD5 on SR Linux and FRR. A separate Junos session established with TCP-AO HMAC-SHA-1-96, key IDs 8 toward Junos and 3 back. | RFC 2385 §2, RFC 5925 §2, RFC 5926 §3 |
| IPv4 default, `198.51.100.0/24` and `2001:db8:4::/48` from FRR | Both vendor RIBs showed the FRR next hop and MED 73 on the /24. | RFC 4271 §5.1, RFC 4760 §3 |
| IPv6 global and global + link-local next hops | Both `/64`s arrived with the global address only. These IPv4 TCP peers lack an IPv6 interface binding. rustbgpd forwards a companion only between peers explicitly bound to the same interface, even on this shared LAN. | RFC 2545 §§3–4: common subnet rule; IPv4 transport needs explicit network information. Not a scoped or link-local-only test. |
| `203.0.113.17/32` via the source's IPv6 address | SR Linux offered Extended Next Hop for IPv4 unicast on IPv6 TCP and received the prefix there, not over IPv4 TCP. | RFC 8950 §§3–4 |
| Communities and long path | SR Linux and Junos showed `65000:10`, `65000:20`, `4200000005:100:1`, RT `65000:100`, BLACKHOLE and GRACEFUL_SHUTDOWN on separate test routes, plus an 80-AS sequence. No discard action was tested. | RFC 1997, RFC 8092 §2, RFC 4360 §4, RFC 7999 §3, RFC 8326 §4 |
| Unknown optional transitive attribute 250 | Junos showed flags `e0` and the 15 bytes of `vendor-stimulus`; SR Linux showed length 15 and Partial set. | RFC 4271 §5 |
| IPv4 Add-Path | Junos advertised send/receive on iBGP: its loopback carried a path ID into rustbgpd and Junos showed IDs on received routes. The same image rejected send on an external group, so the eBGP leg used receive only on Junos. FRR negotiated both directions. | RFC 7911 §§3–5; direction is per family |

**Route server.** The members used ASNs 4200000002 through 4200000005;
the server used 4200000001. FRR reported `rs-client` locally and
`rs-server` remotely. Junos reported `route-server-client` / `route-server`
and `Only-to-customer: 4200000001`. It set local preference 0 on the
GRACEFUL_SHUTDOWN route. The UPDATE to SR Linux retained AS 4200000005
and its next hop without prepending the server AS. It carried OTC
4200000001; SR Linux did not offer Role and displayed attribute 35 as unknown. Role
negotiation and OTC propagation are distinct (RFC 7947 §2.2, RFC 9234
§§4–5). FRR's first-AS check was off for this peering.

**Reflector.** All peers used AS 4200000001. Junos retained local
preference 100 on the iBGP GRACEFUL_SHUTDOWN route; RFC 8326 §4
describes the eBGP procedure. SR Linux and Junos showed
the source ID `10.203.72.5`, cluster `10.203.72.100` and unchanged next
hop on reflected test routes (RFC 4456 §§8, 10). Junos accepted the path
to `192.0.2.2/32` via `10.203.72.2` and hid the second path via
`192.0.2.2` as recursively unresolved (`LoopFound`, RFC 4271 §9.1.2.1).
ORR was not exercised: one BGP-LS node provides no competing IGP paths
or client vantage points.

### Reflector and controller families

| Input | Client observation | Protocol boundary |
|---|---|---|
| RT-Constrain | Junos showed default membership and `4200000001:65000:100/96`. No VPN exports before local interest. Configuring a VRF with RT `65000:100` made Junos advertise that membership. | RFC 4684 §§4, 6 |
| VPNv4 and VPNv6, RD `65000:100` | Junos imported `203.0.113.128/25` with label 100 and `2001:db8:5:100::/64` with label 101, next hops `10.203.72.5` and `2001:db8:72::5`. This SR Linux profile did not accept the L3VPN AFI/SAFI configuration. | RFC 4364 §4.3.4, RFC 4659 §3.2 |
| Labeled unicast | Junos required replacing unicast on this session. It accepted `203.0.113.64/32` and `2001:db8:5:200::/64` with labels 200 and 201. | RFC 8277 §2; one label per route |
| EVPN Types 1–5 | SR Linux with `keep-all-routes` showed one of each: 1–3 used, 5 valid but unused, 4 rejected. Junos received 1, 2, 3 and 5 with the matching RT. Type 4 carried a distinct ES-Import RT; neither client joined that Ethernet segment. | RFC 7432 §§7, 7.6, RFC 9136 §3.1; receipt is not service installation |
| IS-IS Level 2 node | Junos `lsdist.0` showed the node with hostname `vendor-stimulus`. | RFC 9552 §§5.2–5.3; no topology computation |
| Controller-originated destination matches | Junos `inetflow.0` and `inet6flow.0` showed `203.0.113.77/32` and `2001:db8:77::/48` with `traffic-rate:0:0` and action `discard`. | RFC 8955 §§4, 7.1, RFC 8956 §§2–3; no traffic test |

### Change and recovery

| Operation | Observation | Protocol boundary |
|---|---|---|
| Request IPv4 refresh from all clients; request the reverse from Junos and FRR | The capture showed normal requests and FRR Begin/End-of-Route-Refresh markers in both directions. | RFC 2918 §3, RFC 7313 §4 |
| Deny the FRR /24 on export, then restore permit | Both vendor tables lost and regained only the test prefix among the checked routes; the default remained. | RFC 4271 §9.1.3 |
| Withdraw and immediately replace `203.0.113.18/32` | The source sent both messages in one write. Both vendor tables changed from MED 50 to 51. The observation is the final route, not a guarantee of a visible gap. | RFC 4271 §§9.1–9.2 |
| `rbgp prepare-restart`, then terminate; separately kill rustbgpd | Junos logged plain `6/2` for the planned stop. The kill sent no NOTIFICATION. Junos and SR Linux marked the FRR prefix stale on each stop and cleared it on replay. | RFC 8538 §§3–5, RFC 4724 §4 |
| Kill FRR `bgpd` with BFD detached | rustbgpd kept the /24 as stale. FRR restarted with the Restart State bit and re-advertised the route; the stale flag cleared. With BFD attached in a separate trial, BFD Down ended retention. | RFC 4724 §§3–4; no claim of forwarding preservation |
| Isolate Junos, close the daemon socket and reconnect | Junos advertised 45 seconds GR and 90 seconds LLGR. rustbgpd retained `192.0.2.3/32` as stale and then `LLGR_STALE` after its 10-second local GR cap. SR Linux did not offer LLGR and no longer showed the route. | RFC 4724 §4.2, RFC 9494 §§4.2–4.3; not a Junos process reboot or LLGR expiry test |

### Session stops

| Operation on rustbgpd | Wire and client observation | Interpretation |
|---|---|---|
| Reset / disable | Junos logged Cease `6/4` / `6/2` with the supplied reason strings. | RFC 4486 §4, RFC 9003 §2 |
| Lower IPv4 limit to one with two prefixes from FRR | FRR reported Maximum Number of Prefixes Reached (`6/1`). | RFC 4486 §4 |
| Remove the Junos neighbor by reload | The original run logged Administrative Shutdown (`6/2`). Both scripts now require Hard Reset carrying Peer De-configured (`6/9` with `6/3`). | RFC 4486 §4, RFC 8538 §5 |
| Re-add with a different expected ASN | Junos logged OPEN error Bad Peer AS (`2/2`). Correcting the ASN restored the session. | RFC 4271 §6.2 |
| Pause FRR with BFD up | rustbgpd sent Cease `6/10` before the hold timer expired. | RFC 9384 §3 |

The Ceases above used the negotiated Hard Reset wrapper (`6/9`, RFC 8538
§§3, 5); the table gives the inner code. To isolate the removal result
without any router image, run
`python3 tests/interop/scripts/vendor_deconfigure.py target/debug/rustbgpd`
in an isolated Linux network namespace with loopback up. It sends a fixed
OPEN without GR and a KEEPALIVE, waits for Established, removes the peer
by reload and requires an unwrapped Peer De-configured (`6/3`) with no data.

## Mixed-vendor eight-hour run (2026-12-29)

On 2026-12-29 we ran `rustbgpd` development commit `36f54b9575` (a development
commit before 1.0, not a release) for eight hours (`28,802.3 s`, seed
`20261229`) across 118 operations of 13 kinds: `drain_undo` (10) and nine each
of `policy_reload`, `neighbor_add_remove`, `unconfirmed_commit`,
`cert_or_key_change`, `planned_restart`, `daemon_killed`, `vendor_restart`,
`link_down` (20–200 s), `host_move`, `max_prefix_trip`, `disk_full`, and
`clock_jump`. Two EVPN route reflectors (`rr1`, `rr2`) served four VXLAN
leaves: Nokia SR Linux 26.7.2, cJunos Evolved 25.2R1.8-EVO, and two FRR 10.7.1
leaves sharing a dual-homed LACP Ethernet segment. One route server (`rs1`,
mTLS gRPC and TCP-MD5) served ten steady-state members — Nokia SR Linux 26.7.2,
cJunos Evolved 25.2R1.8-EVO, three FRR 10.7.1, two BIRD 2.20.1, one BIRD 3.4.1,
and two GoBGP 4.12.0 — plus an eleventh GoBGP 4.12.0 peer for add/remove.

After each operation we checked route-server Loc-RIB and member-table
transparency against a reference oracle, `rr1` versus `rr2` EVPN equality,
session state across all 18 sessions, `rbgp doctor` on all three daemons, five
10 pps traffic probes during the operation, and 15-minute RSS, FD, thread, and
log-size samples (33 samples; [`result.json`](artifacts/interop/vendor-day-20261229/result.json)).

| Surface | Result |
|---|---|
| Control plane (`rr1`, `rr2`, `rs1`) | 0 panics, 0 `ERROR` lines (`12,212` log lines), 0 RS/RR table mismatches, 0 unexpected flaps, 0/354 red post-op `rbgp doctor` checks; all 9 `disk_full` runs flagged `state_dir.disk` red while keeping 10/10 peers Established, then recovered green |
| `RS-IXP FRR1->BIRD1` probe | 30,986 / 30,986 delivered, 0 lost (`0.000%`) |
| `RS-IXP FRR1->FRR2` probe | 30,911 / 30,938 delivered, 27 lost (`0.087%`) |
| `EVPN-T5v6 SRL->FRR1` probe | 29,853 / 29,866 delivered, 13 lost (`0.044%`), only in op 67 (`vendor_restart` `leaf-frr1`, max gap `1,300 ms`) |
| `EVPN-L2 SRL->EVO` probe | 30,880 / 30,882 delivered, 2 lost (`0.006%`), one packet each in op 5 (`drain_undo`) and op 108 (`daemon_killed` `rr2`) |
| `EVPN-ES SRL->ES` probe | 22,688 / 29,923 delivered, 7,235 lost (`24.18%`), traced below to a missing bridge-port setting in our lab script |
| Daemon resources (start → end) | `rr1` 50.7→47.9 MiB (31 FDs, 17 threads); `rr2` 51.1→47.3 MiB (31 FDs, 17 threads); `rs1` 63.8→59.6 MiB (42 FDs, 17 threads); 23-container lab RAM 7.51–8.01 GiB |

Ops 2–9 (`301.9–1,944.2 s`, the first ~32 minutes) used silent hosts whose MACs
aged out of the Linux bridge's 300 s timer, causing missing Type 2 MAC routes
on both reflectors; after starting 30 s host keepalives before op 10, zero EVPN
routes were missing across ops 10–118.

On the exchange path, `RS-IXP FRR1->FRR2` lost packets in only two operations,
both `vendor_restart` of `rs-frr1`: op 6 (`13 / 108` at `1,190.8 s`) and op 79
(`14 / 108` at `19,193.8 s`). Zero exchange packets were lost during TCP-MD5
key rotations, `disk_full` runs, or `rs1` restarts.

Controlled follow-up runs on the same EVPN fabric reproduced the `EVPN-ES
SRL->ES` loss with FRR 10.7.1 reflectors and no `rustbgpd` (`7,387 / 25,135`,
`29.4%`, versus `6,676 / 25,967`, `25.7%`, with `rustbgpd` `c5ba9625de`), with
0 wire attribute differences across all 261 common reflected EVPN NLRIs on
TCP/179, leaving out attribute order, `ORIGINATOR_ID` and `CLUSTER_LIST`. Captures traced the drops to bridge-port learning left enabled on the
two FRR leaves of our lab: our setup script set VXLAN `nolearning` but omitted
`bridge link set dev vxlan10010 learning off`, so VXLAN-flooded ARP replies
overwrote the `vid=0` FDB row for the CE MAC from `bond-es` to `vxlan10010` and
hit bridge split-horizon (`hairpin off`). Setting `learning off` on all VXLAN
bridge ports on both leaves cut steady-state loss to `0 / 8,372` over 15
minutes with `rustbgpd` reflectors (`25 / 8,659` total, all 25 during a 20 s
LACP cut).

Not tested: large tables or high peer counts, IPv6 route-server peering, BMP,
RPKI or ASPA, FlowSpec, BFD, TCP-AO, hardware ASICs, or unscripted failures.

## Curated leg index

<!-- BEGIN GENERATED: scripts/generate_evidence_index.py -->
<!-- Generated by scripts/generate_evidence_index.py from interop driver headers. Do not edit by hand; run `python3 scripts/generate_evidence_index.py --write`. -->

A curated subset of legs with a reviewed driver header. Drivers without
one are outside this index, not unproven. Each slug is a navigation name
shared with its cookbook page and operator lab; the leg key stays the
driver's M-series identity. Pinned evidence is historical; the current
driver and topology may pin newer images.

| Leg | Slug | Proves | Behavior keys | Pinned evidence | Current recipe |
|---|---|---|---|---|---|
| `m14-rr-frr` | `route-reflector` | IPv4 iBGP client-to-client reflection with ORIGINATOR_ID and CLUSTER_LIST; no IPv6, optimal route reflection, forwarding or scale claim | `stored`, `advertised` | [dated evidence](interop.md#m14-rr-frr-test-results-2026-03-06-frr-1031): FRR 10.3.1, 2026-03-06; the dated result records no daemon revision | [test-m14-rr-frr.sh](../tests/interop/scripts/test-m14-rr-frr.sh) on [m14-rr-frr.clab.yml](../tests/interop/m14-rr-frr.clab.yml) |
| `m22-flowspec-controller` | `flowspec` | IPv4 and IPv6 FlowSpec controller create, replace and delete with local, selected and advertised API views, reconnect, and explicit reconciliation after restart; intent is process-local; no remote enforcement, installation, forwarding or scale claim | `stored`, `selected`, `advertised` | [dated evidence](artifacts/interop/m22-flowspec-controller-20261002/README.md): FRR 10.7.1, daemon 326dc11218f70f75d1a9a103118682d3ab0b1a5a, 2026-10-02 | [test-m22-flowspec-controller.sh](../tests/interop/scripts/test-m22-flowspec-controller.sh) on [m22-flowspec-frr.clab.yml](../tests/interop/m22-flowspec-frr.clab.yml) |
| `m22-flowspec-frr` | `flowspec` | IPv4 FlowSpec injection over gRPC, distribution to FRR and withdrawal propagation without a session flap; later receive-validation phases are not part of this dated result | `stored`, `advertised` | [dated evidence](interop.md#m22-test-results-2026-04-30-frr-1031): FRR 10.3.1, 2026-04-30 | [test-m22-flowspec-frr.sh](../tests/interop/scripts/test-m22-flowspec-frr.sh) on [m22-flowspec-frr.clab.yml](../tests/interop/m22-flowspec-frr.clab.yml) |
| `m24-bmp-frr` | `monitoring-feed` | BMP collector session delivering Initiation, PeerUp and one RouteMonitoring per FRR prefix, with Initiation before PeerUp; not RouteMonitoring ordering, every BMP view, draft BMPv4 or collector outage replay | `encoded`, `advertised` | [dated evidence](interop.md#m24-test-results-2026-03-15-frr-1031--python-bmp-receiver): FRR 10.3.1 and the described Python BMP receiver, 2026-03-15 | [test-m24-bmp-frr.sh](../tests/interop/scripts/test-m24-bmp-frr.sh) on [m24-bmp-frr.clab.yml](../tests/interop/m24-bmp-frr.clab.yml) |
| `m34-policy-soft-reset-frr` | `policy-quickstart` | IPv4 import-policy SIGHUP removes one of three accepted prefixes while preserving the other two and the established session; no .rpol parity, IPv6, forwarding or scale claim | `stored` | [dated evidence](interop.md#m34-test-results-2026-04-30-frr-1031): FRR 10.3.1, 2026-04-30; the dated result records no daemon revision | [test-m34-policy-soft-reset-frr.sh](../tests/interop/scripts/test-m34-policy-soft-reset-frr.sh) on [m34-policy-soft-reset-frr.clab.yml](../tests/interop/m34-policy-soft-reset-frr.clab.yml) |
| `m83-routeserver-multistack` | `route-server` | RFC 7947 transparency, OTC, per-member views, ROV rejection and per-client-best path hiding for BIRD, GoBGP and FRR members under a reduced lab policy; does not qualify the production cookbook policy | `selected`, `advertised` | [dated evidence](interop.md#test-matrix): BIRD 2.19.3, GoBGP 4.10.0 (the lab now pins 4.13.0), digest-pinned FRR 10.7.0, and StayRTR from its latest tag (the lab now pins a digest); local run 2026-10-13, recorded in the M83 test-matrix row | [test-m83-routeserver-multistack.sh](../tests/interop/scripts/test-m83-routeserver-multistack.sh) on [m83-routeserver-multistack.clab.yml](../tests/interop/m83-routeserver-multistack.clab.yml) |
<!-- END GENERATED -->

---

## Test Matrix

### IXP looking-glass contract oracle

The path-scoped `ixp-compat.yml` workflow executes the pinned Bird's Eye v2.1.0
HTTP contract through IXP Manager v7.4.0's concrete Bird's Eye consumer. It
captures success shapes and exact production-mode 400/403/404/503 responses
against a deterministic fake `birdc`; upstream source is cloned temporarily and
installed from its lockfiles. See
[`tests/compat/ixp-manager-birdseye/README.md`](../tests/compat/ixp-manager-birdseye/README.md)
for the pins, fixture provenance, and local reproduction command.
The same gate also runs IXP Manager's exact protocol/export, less-specific
table-search, atomic full-table, and member filtered-prefix methods against a live
`birdwatcher-adapter` before and after a file-backed alias `SIGHUP`, then after
a malformed reload retains the last-good resolver, all at one PID.

This oracle backs a bounded runtime claim: verified IXP Manager 7.4 Bird's
Eye API compatibility with documented BIRD-internal divergences, pinned as
`runtime_compatibility: true` in
[`tests/compat/ixp-manager-birdseye/contract.json`](../tests/compat/ixp-manager-birdseye/contract.json). The
example adapter provides startup-only direct aliases and atomic Unix
`SIGHUP` replacement of a bounded file-backed alias resolver plus the current
consumer's status, BGP inventory/detail, symbols, member received-route, and
member export-route seam with an enforced response maximum. Exact protocol and
export prefix lookups are supported and preserve all Add-Path candidates in
daemon order. Bounded longest-prefix table search atomically returns the
installed winner first and every alternative for that one matched prefix. The
full-table view joins accepted candidates with installed winners under one
shared Received/Best generation and refuses rather than truncates. The
exact `{daemon ASN}:1101:*` filtered-prefix query reads only retained rejects,
scrubs that reserved namespace, and adds one conservative reason. This remains
partial runtime support: the ten reasons active in the pinned v7.4 route-server
templates are mapped, while IDs 2, 4, 11, 12, and 15 are display-only and
remain fallback 0 rather than gaining invented semantics. The full-table view
and longest-prefix table search are served; full-table counts are not, other
wildcard-community pairs follow Bird's Eye's accepted-route wildcard
semantics (every member route carrying `(x, y, *)`), and the contract's
`runtime_compatibility` is `true` — every allow-listed oracle divergence
carries a classification, the allow-list is the documented boundary
(BIRD-internal values stay divergent, the countdown timers and route-change
counters are unsupported, and the product identifies as rustbgpd), and the
gate withdraws the claim if a `must_match` entry re-opens. The adapter's
table identity is a validated view over one global Loc-RIB, and
`api.version` is rustbgpd product identity, not a Bird's Eye version claim;
the claim is the documented-divergence sentence above, never unqualified
Bird's Eye compatibility. Protocol aliases are read at sidecar startup or
from the alias file on an explicit `SIGHUP`; nothing signals the sidecar
automatically, so adding a member means republishing the alias file and
signaling it (or restarting it when direct aliases are used).

The populated leg additionally source-builds pinned Alice-LG 6.2.0 and the
MANRS IXP validation tool from verified temporary checkouts. Alice runs with
prefix lookup enabled, so its routes store reads the adapter's
`/routes/table/{table}` and `/routes/table/{table}/filtered` dumps; it must
consume the adapter's existing seven accepted routes across four up
neighbors, empty filtered endpoints, one labeled split-horizon noexport
route, and one accepted prefix-lookup hit. MANRS then walks those Alice
received-route endpoints and reports the one deliberate synthetic ROA
mismatch. After both populated captures are frozen, a runtime-added fifth
route-server client with an import policy, and an atomically reloaded adapter
alias, expose two retained rejections from a pinned ExaBGP speaker: an
AS-path loop and a policy deny. Restarted Alice must keep the original seven
accepted routes, four empty filtered views, and noexport route unchanged
while its fifth peer exposes no accepted routes, exactly those two filtered
routes tagged `64496:65520:4` and `64496:65520:1` with their configured
`Receiver AS appears in AS_PATH` and `Denied by import policy` labels, and
the global prefix lookup finds both as filtered routes. The pre-fifth-peer
captures must remain hash-identical across that fifth-peer phase. The proof
stops at the backend APIs: it does not cover rendered browser behavior, MANRS
certification, rustbgpd RPKI enforcement, or route-server policy conformance.

### IXP Manager v7.4 manual configuration oracle

The same pinned gate installs the repository's GPL-2.0-only Foil exporter into
a temporary active IXP Manager v7.4 skin, loads upstream's own MySQL fixture,
and invokes the real router configuration generator. Its supported
single-session capture feeds the real `rs-config-render` binary, which must run
the real `rustbgpd --version` and `rustbgpd --check --strict` before writing a
receipt. The checked-in fixture is byte-identical to that live capture.

This is a bounded export/render path, not full IXP Manager template or runtime
compatibility. The renderer refuses applicable enabled production UI filters,
active BIRD skin customizations, the implicit no-transit default, quarantine or
non-route-server modes, protocols other than IPv4/IPv6, disabled large
communities, IRR-enabled clients with an empty IRR answer, missing, malformed,
or zero-port RPKI caches, wrong-family or duplicate client data, peering
addresses that are not the member's own, interfaces of one member with
differing IRR flags, unknown schema versions or fields, incomplete terminal
markers, placeholder or overlong effective authentication, and symlink/public
input or output paths. Members with several router connections render one
session per VLAN interface under strict peer next-hop ownership; IRR-disabled
members render without IRR terms and are named in the receipt.
It renders only independently owned rustbgpd policy; no IXP Manager BIRD
template or GPL source enters the binary or packaged artifacts.
The generated policy names the pinned active AS-path length/first-AS and IRRDB
origin/prefix rejects individually; its 64/65 path boundary and authorized
fallthrough are executed by focused tests.

The local activation helper consumes only a complete strict-check receipt. M96
feeds the live pinned Foil capture into the real renderer/checker, then proves
atomic initial, no-op, hot-reload, and
pre-effect spawn-failure restoration against MD5-authenticated FRR. It proves
exact prior bytes and runtime without a second activation. Focused tests prove
that a started command's failure retains the candidate for explicit recovery.
M96 also covers complete symlink targets, live diff zero, route/session
continuity, unchanged daemon PID/flaps, private modes, literal arguments, and
secret-free receipts/output. M97 adds two exact IPv4/IPv6 handles in one host
namespace: distinct PIDs, state/UDS endpoints, TCP/179 listeners, and real
MD5-FRR sessions, plus a shared durable host fence, paired competing-423
behavior, sequential callbacks, and cross-handle failure containment.
M98 proves the monitoring seam: both pinned v7.4 Nagios generators
(`birdseye-daemons`, `birdseye-bgp-sessions`) filter routers on
`api_type = Birdseye`, so an excluded route server is silently absent rather
than an error. The oracle sets the fixture route server to that API type with
the live adapter URL, renders both generators through the real controller, and
asserts the router's host, service, and hostgroup membership plus both
route-server client session services with the rendered alias names, then runs
the pinned Bird's Eye daemon plugin against the emitted `_apiurl` and requires
`OK` with a populated `Last Reconfigure` and the one configured, down session
counted. Alerting content, thresholds, notification routing, and the session
plugin against a live member session are not covered.
Ambiguous remote or activation effects remain operator
owned. Filter translation, custom-skin migration, and same-AS sibling
next-hop parity (ADR-0107) remain open.

### CI coverage

The hosted `.github/workflows/interop.yml` path gates the following
foundation interop milestone scenarios on every PR that touches
lab-relevant paths (the rest of the matrix below runs on the hosted
kernel-dataplane workflow or manual gates).

A `classify_changes` job runs `scripts/classify_heavy_ci_paths.py` first and
`prime_dev_image` — which every M-series topology job depends on, including
M100 for its current-daemon receiver — is gated on
its `run_labs` output. Workflow path filters exclude documentation-only pull
requests and pushes before any job starts. For a triggered pull request, a
complete three-dot diff that is standalone-fuzz-only or
release/packaging-only skips the entire lab roster. The classifier job checks
out a single commit; for a pull request it fetches the base and head deeper
until their merge base is complete, and fails the check if that takes more
than 1024 commits. The classifier defaults to
every lane on an empty diff, a malformed path, or any mixed diff, and only
`pull_request` events can take its skip path. Every non-documentation push to
`main` admitted by the workflow trigger runs the labs; both workflows also
support manual dispatch. Neither workflow has a scheduled trigger. A draft pull
request runs no labs; marking it ready for review reruns both workflows on the
same head.

- **Foundation** — wire-protocol + core RIB / refresh / policy (incl. the
  ADR-0096 `.rpol` policy-parity receipt, import `next-hop self` toward
  iBGP and route-server-client receivers, and ADR-0137 conditional
  advertisement), RFC 6793 legacy-AS migration, and
  RFC 9072 extended OPEN framing against real FRR (ExaBGP for M94): **M1**,
  **M13**, **M15**, **M80**, **M94**, **M99**, **M114**, **M115**.
- **Address-family + topology** — MP-BGP, RR, multi-path, BGP-LS reflection,
  VPNv4 reflection, RT-Constrain filtering, ORR divergent-best, RR-family
  GR/LLGR stale preservation, multi-cluster ORR, labeled-unicast reflection,
  and experimental Paths-Limit against real FRR and GoBGP (GoBGP for
  M73–M79): **M10**, **M14**, **M16**, **M17**,
  **M73**, **M74**,
  **M75**, **M76**, **M77**, **M78**, **M79**, **M89**, **M116**, and
  global-table SRv6 reflection from FRR 10.7.1 to GoBGP: **M125**.
- **Operational + security** — BMP, transport security, FlowSpec: **M22**, **M24**, **M25**, and the BMP trio + BMPv4 receipt **M81**.
- **Protocol resilience + validation** — max-prefix Cease, RTR v2 ASPA
  validation (roleless and role-aware), dynamic-neighbor admission, RFC 7606
  malformed-UPDATE dispositions, the released-daemon Partial-flag receiver
  differential, and multi-cache RTR/ASPA epoch conformance against real caches:
  **M26**, **M27**, **M28**, **M59**, **M84**, **M91**, **M100**.
- **BGP Roles + OTC** — RFC 9234 role negotiation and Only-To-Customer leak prevention against an FRR 10.7.1 peer: **M55**.
- **Outbound Route Filtering** — RFC 5291/5292 receive-side prefix ORF against an FRR 10.7.1 peer: **M57**.
- **EVPN + SIGHUP** — control-plane sanity, MAC reflection, policy soft-reset, VLAN-aware-bundle (non-zero Ethernet Tag) reflection: **M29**, **M30**, **M34**, **M82** (synthetic leg; the SR Linux vendor leg is local-only), and EVPN Types 1–5 route-reflector GR / EoR / LLGR retention against instrumented GoBGP 4.13.0: **M122**.
- **Bundle VTEP qualification** — synthetic per-member Type 2/3 origination, VLAN-scoped receive, counted unsupported-route drops and scoped withdrawal: **M118** (GoBGP 4.13.0). The separate [M119 local receipt](artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md) qualifies SR Linux import and per-tag forwarding with fresh ARP. The [M120 local receipt](artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md) adds interface-less Type 5 routing on those members.
- **Route-server profile** — RFC 7947 transparency at byte level, per-member
  policy views, a BIRD-only inbound MED-discard boundary proven across the
  pre-normalization wire, normalized RIB, GoBGP downstream view, and metric,
  ROV at import, RFC 9234 OTC toward members, and the §2.3 path-hiding
  contrast (single-best / `per_client_best` / Add-Path, ADR-0101) against
  BIRD 2.20.1 + GoBGP 4.13.0 + FRR 10.7.1 at once (**M83**); exact post-policy
  message-size rejection and stale-route withdrawal against GoBGP 4.13 + BIRD
  2.20.1 (**M87**); dual-stack GoBGP 4.7/BIRD differential with a separate
  negative-completeness deployment (**M92**); and a real BIRD 3.4.1
  optional-transitive-partial type-40 UPDATE whose exact `e0 28 01 00` wire
  tuple is attribute-discarded while the route survives to digest-pinned FRR
  10.7.1 (**M101**).
- **Route-server incumbent and renderer differentials** — a digest-pinned
  OpenBGPD 9.3 dual-stack member proof (**M102**); the GoBGP 4.7 to 4.8
  route-server differential revalidation against the immutable M92 artifacts
  (**M103**); the current-daemon ARouteServer 1.23.2 filtering differential
  reusing the immutable M90 site read-only, plus the ARouteServer 1.27.0
  blackhole `client_community` leg and the upstream ASPA leg (**M104**); and
  an RFC 8950 uniform-fleet route server whose members carry IPv4 and IPv6
  unicast over one IPv6-only session each, plus its sibling that withholds
  those routes from a non-ENHE FRR member (**M107**).
- **Core RR against incumbents** — RFC 4456 reflection + RFC 4724 GR helper-truth against BIRD 2.20.1 clients and OpenBGPD 9.3 clients, plus required-family OPEN enforcement against BIRD 2.20.1: **M85**, **M86**, **M93**.
- **Live policy-presence safety** — ADR-0112 RFC 8212 import-presence transitions qualified for Route Refresh, rejected whole when one peer cannot converge, and converged on the wire when it can: **M95**.
- **Graceful Shutdown** — receiver/initiator coverage across unicast, FlowSpec, and EVPN: **M35**, **M35b**, **M35c**.
- **BLACKHOLE FIB discard** — RFC 7999 install/withdraw plus durable exact-prefix
  crash ownership and an unreceipted `proto bgp` negative: **M41** (the durable
  crash-ownership receipt **M62** runs in the kernel-dataplane workflow below).
- **gRPC/gNMI + EVPN injection** — ADR-0064 mTLS tier enforcement, ADR-0070 gNMI / OpenConfig telemetry + Set, gNMI Subscribe ON_CHANGE, and EVPN Type 5 control-plane injection: **M44**, **M54**, **M56**, **M45**.
- **Inbound RIB backpressure** — ADR-0078 hold-timer survival under an artificially stalled RIB: **M63**.
- **IPv6-only peering** — a session with `disable_ipv4_unicast` negotiating only IPv6 unicast against an FRR 10.7.1 peer: **M64**.

The IXP Manager receipts run outside `interop.yml`:

- **IXP Manager local activation** — pinned v7.4 Foil render, atomic publication, live settlement, and pre-effect restoration against MD5-authenticated FRR: **M96** (local).
- **IXP Manager authenticated lifecycle** — pinned v7.4 API lock/fetch/callback state for two same-host IPv4/IPv6 handles, with shared-fence, database, and MD5-FRR proof: **M97** (local).
- **IXP Manager Nagios monitoring** — pinned v7.4 `birdseye-daemons` and `birdseye-bgp-sessions` generators include the rustbgpd route server, and the pinned Bird's Eye daemon plugin reports `OK` with `Last Reconfigure` against the live adapter: **M98** (`ixp-compat.yml`).

Plus one **kernel-primitive** PR-CI gate that lives in `ci.yml`
rather than `interop.yml` (no containerlab — single Docker
container exercises a real Linux bridge inside a netns):

- **EVPN BUM-flood-suppression primitive** — runs the spike
  (`bum_filter_spike_validates_kernel_primitive`) and the Rust
  netlink round-trip (`linux_dataplane_set_bum_port_flags_round_trip`)
  via the harness at `crates/evpn-linux/tests/docker/`. Validates
  the kernel-side `IFLA_BRPORT_*_FLOOD` triplet on every PR so a
  netlink-attribute encoding regression can't slip past
  PR-CI. Runs in roughly 1-2 min warm.

The hosted `kernel-dataplane` workflow adds the privileged Linux
coverage that needs containerlab, kernel modules, or real netns route tables:
**M36**,
**M37**, **M37+IP**, **M38**, **M39**, **M39b**, **M40**, **M42**,
**M47**, **M48**, **M50**, **M51**, **M51b**, **M52**, **M53**, **M53b**, **M53c**, **M53d**, **M58**, **M60**, **M61**, **M62**, **M65**, **M66**, **M67**, **M68**, **M69**, **M70**, **M71**, **M72**, **M108**, **M109**, **M110**, **M117**, **M121**, **M123**, the conditional
**M43** TCP-AO live-rotation and crash-restart receipts, and the Docker netns
selectors (such as
`fdb_nhg` / `fib_runtime` / `bfd_runtime` / `dataplane_vlan_fdb` /
`svd_fdb_vni` / … — see the `netns` job in `kernel-dataplane.yml` for the full
set). Those jobs run on lab-relevant PRs, non-documentation pushes to `main`, and manual dispatch
on GitHub-hosted `ubuntu-latest` runners; that workflow
carries the same `classify_changes` gate as `interop.yml`.
The current hosted runner advertises `CONFIG_TCP_AO=y`, so M43 runs the
current pinned BIRD 3 TCP-AO topology twice: the existing uninterrupted live-rotation
receipt and a separate destructive crash-restart recovery receipt. The
workflow still probes the selected runner kernel first; a future runner without
TCP-AO support reports a warning and skips only that topology.

M43 is fed by the BIRD 3 source archive in `.github/pinned-archives.sha256`. The
`bird3_archive` job verifies it into a content-addressed cache entry, and the
M43 job restores that entry itself, falling back to the same checksum-verified
fetch on a miss. It is not the only such scenario:
`interop.yml` prepares the same pinned BIRD 3 archive for M101, a pinned
`bird-2.20.1.tar.gz` for M83, M85/M93/M95, and M104, and the M100 control's
frozen `bird-2.19.2.tar.gz`. M43 is the one whose
archive outage is tolerated rather than hard-red. When
the upstream host refuses to serve the pinned tarball, the `check` aggregate tolerates
`m43=skipped` and prints it as `m43=skipped (bird3 archive unavailable
upstream)` alongside a `::warning::` and a job-summary line naming the URL, so
the outage never hard-fails a release gate on evidence about somebody else's
web server. The tolerance is that narrow by construction: it is keyed on the
producer publishing `bird3_status=unavailable`, which only happens when no
bytes ever arrived. An archive that downloads and then fails its pinned
checksum or source-version check is a supply-chain signal, reports
`bird3_status=corrupt`, and stays hard-red; so does an M43 that actually runs
and fails. `scripts/test_kernel_dataplane_bird3_tolerance.py` executes the real
aggregate body against stubbed job results to keep those paths honest.

#### M-series proof quality contract

A `Tested (Mxx)` receipt is only as strong as the evidence its driver asserts.
Proof-critical checks should be target-scoped to the exact peer, prefix or MAC,
VNI or VLAN, VRF or table, protocol or metric, next hop, or kernel object under
test. Broad text scans are acceptable for diagnostics and liveness checks, but
not as the decisive proof for route, FDB, nexthop, or programming state.

If a row claims kernel dataplane proof, the pass condition must include kernel
evidence such as route, FDB, nexthop, VLAN/VNI, or netns state. It must not
fall back to control-plane-only BGP or gRPC evidence when the receipt claims
kernel programming. Drivers should be rerunnable and cleanup-safe: setup and
teardown must not leave owned routes, FDB rows, nexthops, prober files, or
stale topology state behind. Each proof should include a non-vacuity sentinel:
first show the negative, unresolved, or uniquely injected target state, then
prove the positive state and final withdrawal or cleanup.

The remaining interop scripts are local / manual gates because they
need substantial wall-clock (M11 GR and M33 scale soak),
additional fixtures (StayRTR / mock RTR v2 server), or
broader platform-diversity validation beyond the protected hosted matrix.

FastNetMon Community 1.2.10 adds an optional native rustbgpd action. The
Debian 12 package used by M126 omits it, so this lab still exercises
`rustbgpd-gobgp-bridge`. The linked 1.2.9 receipt predates the new package.

| Peer | Version | Topology | Status | Notes | Known Quirks | NOTIFICATIONs Observed |
|------|---------|----------|--------|-------|--------------|------------------------|
| FRR (bgpd) | 10.7.1 | `tests/interop/m0-frr.clab.yml` | Tested (M0) | All 5 tests pass | Needs `no bgp ebgp-requires-policy` | Cease on `clear bgp *` |
| FRR (bgpd) | 10.7.1 | `tests/interop/m1-frr.clab.yml` | Tested (M1; M2 manual procedure) | UPDATE/RIB + attributes, withdrawal, peer restart | FRR advertises 3 prefixes via `network`; best-path is covered by the manual M2 procedure | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m3-frr.clab.yml` | Tested (M3) | 4-node redistribution | 2× eBGP + 1× iBGP FRR peers, route injection, next-hop self for a `0.0.0.0` / `::` injected next hop | — |
| BIRD | 2.20.1 | `tests/interop/m0-bird.clab.yml` | Manual procedure (M0) | Session established in the manual procedure; no automated script asserts it | Needs `/run/bird` dir | Shutdown and reset not repeated on this version |
| FRR (bgpd) | 10.7.1 | `tests/interop/m4-frr.clab.yml` | Tested (M4) | Dynamic neighbor add/delete management | 8 static peers plus one exercised dynamic peer (`FRR-09`); `FRR-10` is in the topology but the driver never adds it | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m10-frr-ipv6.clab.yml` | Tested (M10) | Dual-stack MP-BGP | IPv4 session, IPv6 via MP_REACH_NLRI | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m116-ipv6-next-hop-family-frr.clab.yml` | Tested (M116) | IPv6 unicast keeps an IPv6 next hop over IPv4 transport | An eBGP FRR source sends three IPv6 prefixes over an IPv4 session. rustbgpd's import policy sets `next-hop self` on one, which resolves to the source neighbor's `local_ipv6_nexthop`, and an IPv4 `set_next_hop` on another; export policy toward both receivers sets an IPv4 `set_next_hop` on the third. The IPv4 rewrites do not apply to IPv6 routes. An FRR iBGP receiver and an FRR route-server client must hold all three in their pre-policy Adj-RIB-In with the expected IPv6 next hop. A tshark sidecar in rustbgpd's namespace decodes each receiver-bound `MP_REACH_NLRI` from its raw bytes and requires exactly the expected 16-octet global next hop (neither receiver shares the source's link, so the source's link-local must not reach it; RFC 2545 §3), no IPv6 `MP_REACH_NLRI` with any other next-hop length, no NOTIFICATION other than a collision Cease before Established, and both receiver sessions on their first connection | Single attempt; Extended Next Hop is not negotiated; `next-hop self` over IPv6 transport and the no-`local_ipv6_nexthop` fallback are covered by unit tests |
| FRR (bgpd) | 10.7.1 | `tests/interop/m11-gr-frr.clab.yml` | Tested (M11) | Graceful Restart (RFC 4724) | Short timers (30s restart, 30s stale) | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m12-ec-frr.clab.yml` | Tested (M12) | Extended Communities (RFC 4360) | RT:65002:100 via route-map | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m13-policy-frr.clab.yml` | Tested (M13) | Policy Engine (chains, actions) | 3-node: import chain + export deny/MED/prepend, and plain eBGP export stripping non-transitive Extended Communities | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m14-rr-frr.clab.yml` | Tested (M14) | Route Reflector (RFC 4456) | 3-node iBGP: RR + 2 clients | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m114-import-next-hop-self-frr.clab.yml` | Tested (M114) | Import `next-hop self` toward iBGP and route-server-client receivers | An eBGP FRR source sends two IPv4 prefixes; rustbgpd's import policy sets `next-hop self` on one. An FRR iBGP receiver and an FRR route-server client must hold that prefix with rustbgpd's source-session address in their pre-policy Adj-RIB-In, while the unrewritten control prefix keeps the received next hop. A tshark sidecar in rustbgpd's namespace requires every UPDATE carrying either prefix to have exactly one `NEXT_HOP` with the expected address and no `MP_REACH_NLRI`, with no NOTIFICATION other than a collision Cease before Established and both receiver sessions on their first connection | Single attempt; Extended Next Hop is not negotiated in this lab |
| FRR (bgpd) | 10.7.1 | `tests/interop/m115-conditional-advertisement-frr.clab.yml` | Tested (M115) | Conditional advertisement, advertise-if-absent (ADR-0137) | An FRR source sends a condition prefix, a payload prefix and a control prefix; a definition attached to an FRR receiver advertises the payload only while the condition is absent, with `settle_time = 2`. The condition is the prefix range `192.0.0.0/16 ge 24 le 24`, which the source's /24 falls inside. With the condition present the receiver never holds the payload, explain stops it with `conditional_advertisement_suppressed`, and `bgp_conditional_advertisement_condition` / `_permitted` read present / 0. Withdrawing the condition delivers the payload; re-announcing it withdraws the payload, and the metrics and explain follow. A tshark sidecar in rustbgpd's namespace requires the exact receiver-bound order (condition announce, condition withdraw, payload announce, condition announce, payload withdraw), each payload change at least `settle_time` after the source's condition change, one announcement and no withdrawal of the control, exactly one `NEXT_HOP` per announcement, no `MP_REACH_NLRI`, no NOTIFICATION other than a collision Cease before Established, and both sessions on their first connection | Single attempt; IPv4 unicast only; `advertise_if = "present"` and `condition_policy` are covered by unit tests |
| FRR (bgpd) | 10.7.1 | `tests/interop/m15-rr-frr.clab.yml` | Tested (M15) | Route Refresh (RFC 2918) | SoftResetIn via gRPC | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m16-llgr-frr.clab.yml` | Tested (M16, hosted CI) | Dual-stack LLGR (RFC 9494) | Exact IPv4 2 + IPv6 1 inventory crosses fresh → GR-stale → LLGR-stale → fresh; structured MP/GR/LLGR timer and both-family EoR proof | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m17-addpath-frr.clab.yml` | Tested (M17) | Add-Path (RFC 7911) | Multi-path send, distinct path_ids | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m89-paths-limit-frr.clab.yml` | Tested (M89) | Experimental Paths-Limit (IANA capability 76; active `draft-ietf-idr-addpath-paths-limit-01`) | Unequal IPv4/IPv6 receive limits cap Add-Path export at 2/3 | Digest-pinned image; outside v1 contract |
| BIRD 2 + GoBGP ×3 + arouteserver | BIRD 2.20.1, GoBGP 4.12.0, arouteserver 1.23.2 | `tests/interop/m90-differential.clab.yml` | Tested (M90, local) | ADR-0110 route-server filtering differential | One site input drives arouteserver/BIRD and `rs-config-render`/rustbgpd; 11/11 accept/reject verdicts and rustbgpd explain terms agree | Pinned arouteserver digest; 65/65, with a rust-only policy mutation making the differential red |
| BIRD 2 + GoBGP ×4 + arouteserver | BIRD 2.20.1, GoBGP 4.12.0, arouteserver 1.23.2 | `tests/interop/m106-rs-white-list-control-differential.clab.yml` | Tested (M106, local) | IRR white lists and the daemon's control-community matrix rendered by `rs-config-render`, differential against arouteserver/BIRD | The M90 site plus `white_list_pref`/`white_list_asn`/`white_list_route` and the exact control matrix; 19/19 verdicts and explain terms agree, and eight export expectations (tagging, per-target suppression, announce-to-none override, prepending, scrubbing) hold at every member from both route servers. Later rows add a member TCP MD5 password and a strict-Role member both route servers must refuse | Pinned arouteserver digest; 142/142 plus the offline context proof at 24/24 before the session rows; with them the offline proof passes 29/29 and the lab re-run is pending; M90 fixtures untouched |
| GoBGP ×2 | GoBGP 4.13.0 | `tests/interop/m107-rs-rfc8950-uniform-fleet.clab.yml` | Tested (M107, hosted CI) | RFC 8950 uniform-fleet route server rendered by `rs-config-render` | Two members on an IPv6-only peering LAN carry IPv4 and IPv6 unicast over one IPv6 session each; the rendered sessions carry both families and `strict_peer`. Both members negotiate the exact (IPv4 unicast, IPv6 next hop) Extended Next Hop tuple; each member's IPv4 route with its own IPv6 next hop is accepted with the wire value kept; the same member's route carrying the other member's address is rejected before policy as `next_hop_ownership` / `foreign_next_hop` and never reaches the other member; transparent export hands the originator's IPv6 next hop on verbatim for IPv4 and IPv6 routes. [32/32 local refresh with GoBGP 4.10.0 and 18-check offline context proof (2026-10-05)](../tests/interop/m107-rs-rfc8950-uniform-fleet/README.md#current-pin-refresh-2026-10-05); the earlier GoBGP 4.8.0 receipt remains dated. | Checksum-pinned `gobgp:v4.13.0-m107` built from `Dockerfile.gobgp-v47`; the site is dumped by the pinned arouteserver 1.23.2 image (`prove-context-ingestion.sh`); mixed fleets are refused by the renderer (ADR-0128) and are not part of this lab |
| GoBGP ×2 + FRR | GoBGP 4.13.0, FRR 10.7.1 | `tests/interop/m107-rs-rfc8950-non-enhe.clab.yml` | Tested (M107 sibling, hosted CI) | RFC 8950 route suppression to non-ENHE receiver | Route server with two ENHE-capable GoBGP members and one non-ENHE FRR member on an IPv6 peering LAN; GoBGP member1 announces IPv4 with IPv6 next-hop; capable member2 receives it; non-capable member3 has it withheld (paths=0) while still receiving IPv6 routes; re-enabling capability restores the route | Runs in the m107 job |
| BIRD 2 + FRR | BIRD 2.20.1, FRR 10.7.1 | `tests/interop/m107-rs-next-hop-pair.clab.yml` | Tested (M107 sibling, hosted CI) | Global + link-local next hops (RFC 2545 §3) at a route server rendered by `rs-config-render` | Both members send 32-octet next hops for IPv6 and for RFC 8950 IPv4 unicast; the unmodified `strict_peer` render accepts them by the global address, rejects a foreign one as `foreign_next_hop`, and each member receives the other's routes with the originator's 16-octet global next hop | Runs in the m107 job; also run locally with BIRD 2.19.3 |
| Raw BGP fixture | in-tree Python | `tests/interop/m91-rfc7606-malformed.clab.yml` | Tested (M91, hosted CI) | RFC 7606 revised UPDATE error handling | Malformed MED and AGGREGATOR inputs pin treat-as-withdraw, attribute-discard, session-reset, counters, and the §6 DEBUG capture | Runs in the combined cheap-protocol job |
| GoBGP ×3 + BIRD 2 | GoBGP 4.7.0, BIRD 2.0.12 | `tests/interop/m92-gobgp-v47-rs-differential.clab.yml` | Tested (M92, Hosted CI) | Dual-stack route-server semantic differential | Exact source/target inventories and per-PDU EoRs authorize baseline/mutant/restore diffs; normal and negative-completeness proofs use separate deployments | Official amd64 release hash pinned; synthetic evidence only |
| GoBGP ×3 + BIRD 2 | GoBGP 4.8.0, BIRD 2.0.12 | `tests/interop/m103-gobgp-v48-rs-differential.clab.yml` | Tested (M103, hosted CI) | GoBGP 4.7 → 4.8 dual-stack route-server differential revalidation | A sibling exact 56/0 baseline/mutant/restore proof plus separate 17/0 missing-EoR refusal reuse the five current M92 configs read-only. Every live 4.8 raw oracle must equal archived 4.7 after recursive deletion of only `age`; its separately versioned golden changes only header source/generation, with route records and trailer byte-identical. | Official amd64 release archive and both binary hashes pinned; M92 artifacts remain immutable; synthetic evidence only |
| BIRD 2 + GoBGP ×3 + ARouteServer | BIRD 2.20.1, GoBGP 4.13.0, ARouteServer 1.23.2 + 1.27.0 | `tests/interop/m104-arouteserver-current-rs-differential.clab.yml` | M104 hosted gate | Current-daemon sibling of the immutable M90 filtering differential plus ARouteServer 1.27.0 blackhole `client_community` differential | Leg 1 (1.23.2) reuses the exact M90 site, member configs, and 4-accept/7-reject corpus read-only: unchanged context proof at 23/23 and live differential at 74/0, including exact `reject-irrdb-prefix-filtered` attribution, BIRD cause tags, and six surviving sessions. Leg 2 (1.27.0, `site-1.27`) runs on a fresh deploy of the same topology at 46/0, comparing complete standard, large, and extended community sets received by GoBGP members from rustbgpd and BIRD for `blackhole_filtering.client_community` (`action: add`, `action: replace`, and control with no client community, plus normal-route controls). Leg 3 (`site-aspa`, `--leg-aspa`) runs on a fresh deploy at 40/0 and compares upstream-only RTR v2 ASPA accept/reject between ARouteServer-rendered BIRD and rustbgpd for valid, invalid, unknown, upstream-invalid/downstream-valid contrast, and blackhole-bypass routes. | Both ARouteServer manifests/configs/packages, staged BIRD source/runtime/`bird -p`, GoBGP archive/binaries/image, and checked-out rustbgpd SHA/image all fail closed; single attempt per leg |
| rustbgpd + BIRD + OpenBGPD + GoBGP + FRR | rustbgpd 0.90.4, BIRD 3.4.1, OpenBGPD 9.3, GoBGP 4.12.0, FRR 10.7.1 | `tests/interop/m105-live-as-set.clab.yml` | Observed (M105, local; 2026-12-27) | [Live IPv4 AS_SET receiver matrix](../tests/interop/m105-live-as-set/README.md) | One raw route-server client sends an ordinary AS_SEQUENCE control accepted by all five, then a two-member AS_SET with receiver defaults unchanged: only GoBGP installs it in accepted Adj-RIB-In. All processes remain live and both prefixes disappear after withdrawal. Generated packet artifacts are local and not committed; this is an observation, not a conformance ranking, and absence does not distinguish policy rejection from treat-as-withdraw. | None; all five sessions remain Established |
| FRR (bgpd) | 10.7.1 | `tests/interop/m99-rfc9072-extended-open-frr.clab.yml` | Tested (M99, hosted CI) | RFC 9072 extended Optional Parameters framing | Two links to one digest-pinned FRR process: forced-small extended versus classic control. Host tshark exports only raw TCP payload and sequence metadata; an independent reassembler proves four gap-free directions, exact 348-byte/313-capability-octet and 49-byte rustbgpd OPENs, exact type-2 parameter consumption, non-empty common capability inventories, one OPEN per stream, and no NOTIFICATION. | FRR is passive on both links so capture is armed before the only connection attempt; the proof runs exactly once. |
| Released rustbgpd + BIRD + OpenBGPD + FRR | rustbgpd 0.67.0, BIRD 2.19.2, OpenBGPD 9.3, FRR 10.7.1 | `tests/interop/m100-partial-receiver.clab.yml` | M100 hosted gate | Exact Partial-flag receiver differential | A raw source sends MED, ORIGINATOR_ID, CLUSTER_LIST, MP_REACH, and MP_UNREACH with exact flags `0xa0` to all four receivers while a separate session observes resulting route state. The exact 20-cell matrix pins accepts, same-session candidate withdrawal, treat-as-withdraw, and reset; every reset requires exact UPDATE `3/4` bytes followed by close and next-epoch re-establishment. The rustbgpd 0.67.0 column is a frozen historical receipt: it stays digest-pinned and keeps the outcomes that release produced. The `rustbgpd_current` row below is the receiver that follows the tree. | Digest-pinned released receiver images, checksum-staged BIRD source, exact runtime/config preflight, single attempt, and successful-run artifact; proof-only with no production or configuration changes. |
| Current rustbgpd beside the frozen M100 receivers | rustbgpd built from the tree under test (`rustbgpd:dev`) | `tests/interop/m100-partial-receiver.clab.yml` (`rustbgpd-current` node) | M100 hosted gate | Partial-flag handling of the current daemon for an external neighbor | The same raw source sends the same five `0xa0` attribute byte strings to a fifth receiver, judged by its own `rustbgpd_current` rows: MED is treat-as-withdraw with the session kept, ORIGINATOR_ID and CLUSTER_LIST are attribute-discard with the route kept, and MP_REACH / MP_UNREACH reset the session with exact UPDATE `3/4` bytes. Each row also requires exactly one matching increment of `bgp_update_malformed_total` and `bgp_update_malformed_causes_total` for the source peer, which is what separates attribute-discard from plain acceptance. Additionally, the well-formed baseline for ORIGINATOR_ID asserts `bgp_path_attribute_discarded_total{type_code="9"}` is exactly 1. The route projection carries no ORIGINATOR_ID field, so the attribute's absence from the installed route is not observed here; the discard counter is the whole claim. | Runs in the same deploy as the frozen matrix and is verified separately, so neither expectation set can satisfy the other. The raw peer is an eBGP route-server client; the iBGP branch of ORIGINATOR_ID / CLUSTER_LIST handling (treat-as-withdraw) cannot be driven with these byte strings and stays at unit coverage. |
| BIRD + FRR | Manifest-pinned BIRD 3, FRR 10.7.1 | `tests/interop/m101-routeserver-bird332.clab.yml` | Tested (M101, hosted CI) | Real-speaker RFC 7606 attribute-discard at an IPv4-unicast route server | Both peer containers remain asleep until configured/local image identity, exact runtime versions, and both configs pass. Capture is armed before any BGP daemon starts. BIRD emits the exact optional-transitive-partial type-40 tuple `e0 28 01 00`; rustbgpd accepts the route after discarding only that attribute, preserves standard/Large Communities in post-policy Adj-RIB-In and on FRR, advances exactly `attribute_discard +1 / treat_as_withdraw +0 / session_reset +0`, and proves import plus member-scoped export denies with positive controls and explain/advertised surfaces. Deterministic withdrawal leaves both sessions Established with no flap delta. Exact 27/0; no Prefix-SID, labeled-unicast, SR, or AS_SET breadth is claimed. | The BIRD version and source archive SHA-256 follow the [archive manifest](../.github/pinned-archives.sha256); build the current local image with the [pinned BIRD 3 build recipe](#pinned-bird-3-images-m43-and-m101). Pull the current reviewed FRR identity exactly with `docker pull quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`. |
| OpenBGPD + FRR | OpenBGPD 9.3, FRR 10.7.1 | `tests/interop/m102-routeserver-openbgpd92.clab.yml` | Tested (M102, hosted CI) | Dual-stack route-server member interoperability | Digest-pinned sleeping peers are identity-, runtime-, and config-preflighted before sidecar capture and daemon start. The exact 32/0 proof uses four-octet ASNs 4200000102/4200000201/4200000202 and enforced role, policy, AS4, RFC 8950 Extended Next Hop, and IPv4/IPv6 negotiation (OpenBGPD resets the session on an IPv4-unicast `MP_UNREACH_NLRI` or a 4-octet IPv4 `MP_REACH_NLRI` next hop, so the FRR IPv4 route and its withdrawal pin the classic-body encoding); proves bidirectional transparent AS_PATH plus standard/Large Communities; independently reassembles retransmitted TCP to decode AS_TRANS, capabilities 65 and 9, both MP tuples, and exact IPv4 UPDATE fields (AS_PATH, NEXT_HOP, standard and Large Communities, and NLRI); covers explicit import/export policy; withdraws all four directional-family routes; and pins unchanged sessions/flap counters. Malformed Partial and AS_SET behavior are out of scope. | `docker pull openbgpd/openbgpd@sha256:376cbae443397809c6325e23b4292ed7cd22a297db6bc52136b4e2f74da09e9b` |
| FRR (bgpd) | 10.7.1 | `tests/interop/m18-extnexthop-frr.clab.yml` | Tested (M18) | Extended Next-Hop (RFC 8950) capability advertisement | IPv4-transport session: FRR receives rustbgpd's capability but advertises its own only over IPv6 transport, so it is not negotiated and IPv4 routes keep an IPv4 next hop. Negotiated ENHE is covered by M53 and M107 | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m20-privateas-frr.clab.yml` | Tested (M20) | Private AS Removal | remove/all/replace modes | — |
| FRR + StayRTR | 10.7.1 + 0.6.4 (digest-pinned) | `tests/interop/m21-rpki-frr.clab.yml` | Tested (M21) | RPKI origin validation via RTR | StayRTR serves static VRP JSON | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m22-flowspec-frr.clab.yml` | Tested (M22) | FlowSpec inject + distribute + withdraw; separate [100-rule dual-stack controller qualification](artifacts/interop/m22-flowspec-controller-20261002/README.md) | Controller driver checks local intent, mutation outcomes, post-export advertised state, received-winner masking, reconnect and restart reconciliation. The [lease-expiry leg](../tests/interop/scripts/test-m22-lease-expiry.sh), a single-attempt step of the hosted M22 job, checks that a killed controller's leased blackhole and FlowSpec rule leave FRR after the lease deadline and within lease + 5 s, and that a restarted controller's refused renewal and re-add restore them. FRR is the external receiver; this does not qualify forwarding or GR/LLGR retention. | — |
| GoBGP | 4.13.0 | `tests/interop/m23-gobgp.clab.yml` | Tested (M23) | Bidirectional route exchange | Custom image: `docker build -t gobgp:interop -f tests/interop/Dockerfile.gobgp tests/interop/`. The original 2026-03-15 receipt ran GoBGP 4.3.0; the current fixture image builds 4.13.0 | — |
| Controlled raw source + GoBGP | GoBGP 3.37.0 | `tests/interop/m112-srv6-l2-reflection.clab.yml` | Tested (M112, local; 2026-09-06) | [Controlled SRv6 L2 reflection](../tests/interop/m112-srv6-l2-reflection/README.md) | MAC-only Type 2 with TLV6 / End.DT2U, full SID and IPv6 next hop: exact announced service bytes, typed RR visibility, malformed replacement withdrawal, recovery and a survivor route all pass. Withdrawals match the RFC route key; raw labels remain in the [receipt](artifacts/interop/m112-srv6-l2-20260906T192025Z/README.md). Offline negative controls and receipt replays run in CI. The [semantic replacement receipt](artifacts/interop/m112-srv6-semantic-20260906T200333Z/README.md) proves retained invalid bytes and typed fields, selection/export exclusion, observer withdrawal, and recovery without survivor churn. | Manual topology; controlled origination, no forwarding or complete EVPN-over-SRv6 claim |
| Controlled raw BGP sources + receiver | Pinned TShark 4.2.2 decoder | [M113 loopback runner](../tests/interop/m113-smet-reflection/README.md) | Tested (M113, local; 2026-10-01) | EVPN Type 6 SMET reflection and recovery | [Captured proof](artifacts/interop/m113-smet-20261001T180815Z/README.md): 41 protocol phases, 15 TCP connections, and 46 reflected SMET NLRIs. Full keys, raw flags, next hops, and RR attributes; flags-only replacement, alternate-path withdrawal, UPDATE-wide treat-as-withdraw with sibling removal and same-session recovery; six structural-error resets with same-peer reconnect. Raw TCP transcripts and independent TShark fields must agree. | Controlled raw peers, no vendor interoperability, forwarding, origination, proxy, or scale claim; Type 6 SMET relay remains alpha |
| GoBGP ×2 | 4.13.0 | `tests/interop/m73-bgpls-reflection-gobgp.clab.yml` | Tested (M73) | ADR-0077 BGP-LS reflection/export real-peer receipt | Three-node iBGP topology: GoBGP source -> rustbgpd RR -> GoBGP sink, all negotiating BGP-LS (`AFI 16388 / SAFI 71`). The source injects one deterministic RFC 9552 Node NLRI (`node-name m73-node`) through the GoBGP CLI; the driver asserts rustbgpd exposes it through `rbgp rib bgpls` with non-empty opaque payload and BGP-LS Attribute bytes, the sink receives the reflected route with the Node-name BGP-LS Attribute intact, and source withdrawal removes the route from rustbgpd and the sink. This proves the SAFI 71 reflection and withdrawal path specifically. SAFI 72 reflection shares the SAFI 71 pipeline and is implemented, but is not yet real-peer interop-proven; local topology production and BGP-LS Add-Path remain deferred. GR/LLGR stale preservation for BGP-LS/BGP-LS VPN is implemented and covered by M77. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). | Official GoBGP 4.13.0 linux/amd64 release archive, checksum-built as `gobgp:bgpls`: `docker build --build-arg GOBGP_VERSION=4.13.0 --build-arg GOBGP_SHA256=9d5e9c41c5d16e283b23399de2cc9199e41f6486c6f048a60eeefb54f948ac2c -t gobgp:bgpls -f tests/interop/Dockerfile.gobgp-v47 tests/interop` |
| GoBGP ×2 | 4.13.0 | `tests/interop/m74-vpnv4-reflection-gobgp.clab.yml` | Tested (M74) | ADR-0077 VPNv4/VPNv6 (SAFI 128) route-reflection real-peer receipt | Three-node iBGP topology: GoBGP source -> rustbgpd RR -> GoBGP sink, negotiating `l3vpn-ipv4-unicast` and `l3vpn-ipv6-unicast` over the same IPv4 sessions. The source injects two routes per family using the same RDs (65000:1 / 65000:2) across AFIs, with distinct inner prefixes, labels, RTs, and next-hops. Family+peer-scoped `rbgp rib vpn` rows and family-scoped sink adj-in JSON prove exact per-key single-path identity and preserve every field plus RFC 4456 ORIGINATOR_ID / exact CLUSTER_LIST on that same path. Synthetic negatives reject a second path, cross-path attribute lending, and a wrong family. VPNv6 RD1 withdrawal precedes VPNv4 RD1; each leaves exact cross-family RD2 state. The RR keeps `ip -M route` empty and neither inner prefix appears in IPv4/IPv6 table-all output. Add-Path and GR/LLGR are not exercised by M74; M77 provides the VPNv6 GR/LLGR real-peer lifecycle receipt. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). | Stock `gobgp:interop` image |
| FRR + GoBGP | 10.7.1 + 4.12.0 (2026-09-06 receipt: 3.37.0) | `tests/interop/m111-srv6-l3vpn-reflection.clab.yml` | Tested (M111, local; 2026-09-06) | [SRv6 L3VPN reflection](../tests/interop/m111-srv6-l3vpn-reflection/README.md) | VPNv4 and VPNv6 with IPv6 next hops cross an unchanged-next-hop RR. Captured receive capabilities, exact Prefix-SID/NLRI/next-hop bytes, expected RR additions, transposed SID reconstruction matching FRR allocation, independent withdrawals, and session continuity all pass. A [typed-view rerun](artifacts/interop/m111-srv6-l3vpn-typed-20260906T191107Z/README.md) also checks CLI raw and typed SID fields, labels and route identity against wire and FRR state; the [original receipt](artifacts/interop/m111-srv6-l3vpn-20260906T172814Z/README.md) remains unchanged. Manual only; no RR forwarding, EVPN L2 service or scale claim. A [rerun with semantic eligibility](artifacts/interop/m111-srv6-eligibility-20260906T200426Z/README.md) preserves both valid transposed services. | None; both sessions remain Established |
| FRR + GoBGP | 10.7.1 + 4.13.0 | `tests/interop/m125-srv6-global-reflection.clab.yml` | CI qualification (M125) | [Global-table SRv6 reflection](../tests/interop/m125-srv6-global-reflection/README.md). RFC 9252 §5 global IPv4 and IPv6 unicast with FRR-originated End.DT4/End.DT6 SIDs, no RD, RT or label, reflected to a GoBGP observer. Checks the received, selected and advertised RR views and the observer's view; a packet oracle checks exact NLRI, IPv6 global next hop and Prefix-SID bytes, then per-family withdrawal. Neither prefix may enter a reflector kernel table. Control-plane reflection only; no RR SID allocation or forwarding. | — | None; both sessions remain Established |
| FastNetMon Community + FRR | 1.2.10 + 10.7.1 | `tests/interop/m126-fastnetmon-rtbh.clab.yml` | Local (M126) | [FastNetMon RTBH through rustbgpd](../tests/interop/m126-fastnetmon-rtbh/README.md). The official FastNetMon package bans and unbans an IPv4 /32 and an IPv6 /128 from a replayed attack through `rustbgpd-gobgp-bridge`; FRR receives BLACKHOLE with next-hop self, and the withdrawals. Records a rustbgpd restart (FRR holds stale bans, drops them at End-of-RIB, relearns them on the bridge replay), a bridge restart, and an unban while rustbgpd is stopped. Repeats both restart cases with `gr_eor_grace_time`: FRR keeps the bans while the bridge replays inside the window, and a ban lifted during the outage stays until the window ends. A last restart lists the bridge in `gr_eor_replay_owners`: its replay-complete signal releases End-of-RIB after the replayed bans, judged on FRR's millisecond log, long before the window's deadline. Control plane only. | Not in CI: downloads the vendor package and runs about seven minutes | — (restarts use SIGTERM; no NOTIFICATION assertion) |
| GoBGP ×3 | 4.13.0 | `tests/interop/m75-rtc-vpnv4-filter-gobgp.clab.yml` | Tested (M75) | RFC 4684 RT-Constrain (SAFI 132) VPNv4 reflection-filtering real-peer receipt | Four-node iBGP topology: GoBGP source (VRFs blue RT 65001:100 + red RT 65001:200, one VPNv4 route each) -> rustbgpd RR -> an RTC-negotiating GoBGP sink (VRF blue only) plus a second sink WITHOUT the `rtc` family. The driver asserts both RTC peers **accept the RR's self-originated default RTC NLRI into adj-in** (the wire pin that it carries the mandatory empty AS_PATH — without it GoBGP treat-as-withdraws the UPDATE and PEs suppress their VPN routes toward the RR), the RR consequently receives both VPN routes, `rbgp rib rtc` exposes the local default plus the clients' /96 membership NLRIs (Loc-RIB best-path-only view), RTC NLRIs themselves reflect between clients with ORIGINATOR_ID, **strict filtering** (the RTC sink receives exactly the blue route and never red), the non-RTC sink receives BOTH routes unfiltered (SAFI 132 not negotiated ⇒ no filtering), widening / narrowing the sink's membership delivers / withdraws the red route with **zero session flaps**, an injected default RTC NLRI matches all RTs and its withdrawal narrows back, the RR installs nothing into any dataplane, and the RR's UPDATE counters stay quiet after convergence (no GoBGP-#1630-style RTC reflection storm). The iBGP fixture creates and deletes a sink VRF with default membership present. Direct RTC injection separately checks a different origin AS. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). | Stock `gobgp:interop` image |
| GoBGP ×5 | 4.13.0 | `tests/interop/m76-orr-divergent-best-gobgp.clab.yml` | Tested (M76; exact 35/0 refresh) | RFC 9107 Optimal Route Reflection divergent-best real-peer receipt | Six-node iBGP topology: a **linkstate-only** GoBGP source, two GoBGP PEs, and two GoBGP clients around a rustbgpd RR. The source injects a four-link BGP-LS square (A→X=1, A→Y=10, B→X=10, B→Y=1) via `gobgp global rib add -a ls link` with byte-identical node-descriptor tuples so both links into a node intern to one graph node; the PEs announce the SAME prefix with next-hops that resolve to X and Y; the clients are pinned to vantages A / B via `orr_vantage`. The driver asserts `rbgp topology` exposes the square (4 nodes / 4 links) and `rbgp orr` resolves both vantages with their bound peers; **the divergence** — for one prefix, c1's best carries NEXT_HOP 10.0.9.1 / ORIGINATOR_ID pe1 while c2's carries 10.0.9.2 / pe2; a topology-driven flip (re-adding A→X at metric 100) moves ONLY c1 with **zero session flaps and zero UPDATEs toward the unaffected client** (quiet-counter pin); withdrawing all four links unresolves both vantages and BOTH clients converge to the identical standard best (deterministic lowest-peer-address PE); re-injecting the square restores the divergence; the RR installs nothing into any dataplane; and the linkstate-only source session **never flaps across the run** — the wire-level regression pin for the implicit-IPv4 negotiation fix (#632), which this topology exposed (classic-NLRI IPv4 UPDATEs leaked to an ls-only peer hard-reset the GoBGP session). **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). | Official GoBGP 4.13.0 linux/amd64 release archive is checksum-built through `Dockerfile.gobgp-v47`; M76 preflights the exact configured reference, resolved image ID, amd64/x86_64 runtime, CLI and daemon versions, and both binary SHA-256 values before any daemon starts |
| GoBGP ×5 | 4.13.0 | `tests/interop/m77-gr-llgr-rr-gobgp.clab.yml` | Tested (M77) | VPNv4/VPNv6/RTC GR+LLGR and BGP-LS GR stale-preservation real-peer receipt (RFC 4724 + RFC 9494) | The rustbgpd RR peers with a restartable GoBGP PE (VPNv4, VPNv6, and RT-Constrain with per-family `mp-graceful-restart` + LLGR), a GoBGP client with LLGR, two VPN receivers without LLGR (iBGP and eBGP), and a BGP-LS source with plain GR. Both VPN families ride the existing IPv4 sessions. The driver injects deterministic blue/red VPNv6 routes with the M74-proven GoBGP CLI form and asserts exact family/source/RD/prefix inventories at the RR and client. A first PE kill retains VPNv4, VPNv6, and RTC stale with client routes surviving and flap/UPDATE counters flat; relaunch (`gobgpd -r`) re-injects only blue before EoR, so blue becomes fresh while red is swept and withdrawn in both VPN families. After a second kill, blue moves from GR-stale to LLGR-stale and is withdrawn at expiry. At promotion, the capable client receives `LLGR_STALE` in both VPN families. The iBGP receiver without LLGR gets `LLGR_STALE`, `NO_EXPORT` and `LOCAL_PREF` 0, and the eBGP receiver without LLGR loses both routes. The BGP-LS arm keeps the ORR vantage resolved through its GR window and unresolves at expiry. Every negative query is fail-closed, the MPLS table stays empty, and neither VPNv6 inner prefix appears in the IPv6 kernel table. **Hosted CI** in `.github/workflows/interop.yml`. | Official GoBGP 4.13.0 linux/amd64 release archive is checksum-built through `Dockerfile.gobgp-v47`; M77 preflights the exact image ID, amd64/x86_64 runtime, CLI and daemon versions, and both binary SHA-256 values before any daemon starts. Its fail-closed RTC parser accepts only the 4.6 `default` and 4.8 `0:0:0/0` spellings while requiring one exact peer, next-hop, empty-AS_PATH, and MP_REACH membership row |
| GoBGP ×5 + rustbgpd ×2 | 4.13.0 | `tests/interop/m78-multicluster-orr-gobgp.clab.yml` | Tested (M78) | RFC 9107 multi-cluster ORR + inter-RR Add-Path real-peer receipt | Seven-node topology: two rustbgpd RRs in different clusters (1.1.1.1 / 2.2.2.2) with a non-client inter-RR iBGP session negotiating **Add-Path both directions**, a linkstate GoBGP source feeding both LSDBs the M76 square, one PE and one vantage-pinned client per cluster announcing/receiving the same prefix with different next-hops. The driver asserts each RR learns the other cluster's path over the inter-RR session with a **non-zero Add-Path path_id on the wire**, the two clients receive divergent topologically-correct bests, a metric flip moves one client onto a path its RR holds only via the other RR (CLUSTER_LIST naming both clusters, zero churn to the unaffected client), withdrawal propagates across the inter-RR session, and neither RR touches any dataplane. **Hosted CI** in `.github/workflows/interop.yml`. | Official GoBGP 4.13.0 linux/amd64 release archive, checksum-built as `gobgp:bgpls`: `docker build --build-arg GOBGP_VERSION=4.13.0 --build-arg GOBGP_SHA256=9d5e9c41c5d16e283b23399de2cc9199e41f6486c6f048a60eeefb54f948ac2c -t gobgp:bgpls -f tests/interop/Dockerfile.gobgp-v47 tests/interop` |
| GoBGP ×2 | 4.13.0 | `tests/interop/m79-labeled-reflection-gobgp.clab.yml` | Tested (M79) | RFC 8277 labeled-unicast (SAFI 4) route-reflection + GR real-peer receipt | Three-node iBGP topology: GoBGP PE -> rustbgpd RR -> GoBGP client, negotiating `ipv4-labelled-unicast` AND `ipv6-labelled-unicast` on the same v4 session (the v6 arm rides MP-BGP with a v6 next-hop). The PE injects three labeled routes — single label, a **multi-label stack** (801/802), and an IPv6 labeled route — and the driver asserts rustbgpd exposes all three through `rbgp rib labeled` with label stack / next-hop / family intact, the client receives the two single-label reflections with **label and next-hop preserved verbatim** plus RFC 4456 ORIGINATOR_ID and CLUSTER_LIST, the multi-label stack is **withheld** from the client (no Multiple Labels Capability is negotiated, RFC 8277 §2.1/§3.2.1: absent from the client's adj-in across a bounded window and counted in `bgp_exact_export_rejections_total{reason="multiple_labels_not_negotiated"}`), a relabel is an implicit replace end to end (exactly one path, new label, no flap), withdrawal of the stack (GoBGP echoes the stack instead of the RFC 8277 §2.4 compatibility field) removes exactly that route with no session flap and no UPDATE toward the client, a kill -9 GR window (RFC 4724) holds the labeled routes stale with **zero UPDATEs toward the client**, the relaunched (`gobgpd -r`) PE's End-of-RIB sweeps exactly the not-re-advertised route, and the RR installs nothing into any dataplane (`ip -M route` empty). **Hosted CI** in `.github/workflows/interop.yml`. | Official GoBGP 4.13.0 linux/amd64 release archive, checksum-built as `gobgp:bgpls`: `docker build --build-arg GOBGP_VERSION=4.13.0 --build-arg GOBGP_SHA256=9d5e9c41c5d16e283b23399de2cc9199e41f6486c6f048a60eeefb54f948ac2c -t gobgp:bgpls -f tests/interop/Dockerfile.gobgp-v47 tests/interop` |
| FRR ×3 | 10.7.1 | `tests/interop/m80-rpol-policy-parity-frr.clab.yml` | Tested (M80) | ADR-0096 `.rpol` policy parity vs FRR route-maps (incl. asn-set origin-AS + `route.family` predicates) | Four-node topology: rustbgpd runs its whole policy surface from an `.rpol` file (`[policy] rpol_files`, parameterized `customer-in(peer_lp)` + `src-default` + `edge-out`) while an FRR **parity** node expresses the same intent as route-maps / prefix-lists / community-lists; both receive one route matrix — IPv4 **and IPv6 unicast over the same MP-BGP sessions** — from a source FRR and export to a downstream FRR. 44/44: **route-for-route import parity** (prefix-set ge/le boundary, community-set match, community add + remove, LOCAL_PREF set, as-path regex reject, a modify-then-continue term, the same parameterized policy instantiated as `customer-in(200)` vs `customer-in(300)` for two peers, `route.origin-as in <asn-set>` vs FRR's anchored `_64999$` as-path regex, and **family-branched terms whose v4/v6 partner twins carry the same origin AS and diverge on LP/community purely by `route.family`** — the non-vacuity pin — normalized {LP, MED, communities} tuples compared between `ListBestRoutes` and vtysh JSON per family) and **export parity** (the downstream compares MED / communities / deny on the rustbgpd path vs the FRR path per prefix, v4 MED 50 vs the family-branched v6 MED 60 both engines); `rbgp policy check` runs the file's in-language tests incl. family fixtures (exit 0); `rbgp policy test` dry-runs a `customer-in(500)` candidate over the live dual-family RIB (counts + per-term hits + before/after diffs); `rbgp policy stats` shows nonzero live term hits **export and import** (`--direction`, incl. the import-chain install generation); `rbgp policy explain` traces name the deciding import source term (`partner-v6`), while `rbgp rib advertised --explain` proves `chain_default_permit`, exact MED 60, and no stale final-member attribution; an `.rpol` edit under traffic (LP flip + SIGHUP, m34 pattern) hot-applies with **zero session flap and a wire-observed Route Refresh at exactly the one peer whose resolved chain changed** (FRR `routeRefreshRecv` counters; the content-identical policies on the other peer trigger nothing on the wire) and the edited peer's import-chain install generation bumps; no dataplane writes (v4 or v6). **Hosted CI** in `.github/workflows/interop.yml`. | — |
| FRR + BMP receiver | 10.7.1 | `tests/interop/m24-bmp-frr.clab.yml` | Tested (M24) | BMP Initiation, PeerUp, RouteMonitoring | Python TCP receiver validates Initiation sys_name and message ordering, and decodes both FRR prefixes from RouteMonitoring UPDATEs | — |
| GoBGP ×2 + StayRTR + pmacct + gobmp + tshark | GoBGP 4.13.0, StayRTR 0.6.4 (digest-pinned), pmbmpd 1.8.1-git 20260513 (bleeding-edge, digest-pinned), gobmp master 2026-06-24 (digest-pinned), tshark 4.4.7 | `tests/interop/m81-bmp-trio-gobgp.clab.yml` | Tested (M81) | The BMP trio receipt: RFC 8671 Adj-RIB-Out + RFC 9069 Loc-RIB + RFC 9972 policy-rejection and RPKI validation-state stats + BMPv4 TLV framing (draft-ietf-grow-bmp-tlv-21) | rustbgpd streams all three RM views to pmacct and gobmp as independent semantic v3 oracles plus raw v3/v4 sinks under tshark capture. PE1 policy rejects one dedicated IPv4 and one IPv6 route; the raw oracle pins exactly two type-22 length-11 rows with values 1 and a byte-equal v3 body/v4 Stats TLV value. It also pins pre-policy type-19 rows equal to type 21 plus type 22 per family, with global types 7/18 omitted because both sessions negotiate VPNv4. Digest-pinned StayRTR loads exactly two IPv4 and two IPv6 VRPs; PE1 retains one Invalid, one Valid, and one NotFound post-policy path in each family, and the raw oracle pins exact type-35/36/37 rows plus byte-equal v3/v4 bodies. The same oracle pins draft-21 BGP Message TLV type 4, index 0, Stats TLV code 1, byte-equal embedded PDUs, reconnect dump/EoR behavior, and absence of ambiguous type-5 Path Marking. Path Marking remains unavailable until its draft receives a non-colliding assignment. **Hosted CI** in `.github/workflows/interop.yml`. | Dedicated images: `docker build -t bmpsink:m81 -f tests/interop/Dockerfile.bmpsink tests/interop`; StayRTR, pmacct, and gobmp digest-pinned in the topology |
| GoBGP ×2 | 4.13.0 | `tests/interop/m82-evpn-bundle-synthetic-gobgp.clab.yml` | Tested (M82) | ADR-0092 EVPN VLAN-Aware Bundle (non-zero Ethernet Tag) reflection — GoBGP-synthetic slice | Three-node iBGP topology: GoBGP source -> rustbgpd RR -> GoBGP sink, all negotiating `l2vpn-evpn`. The source originates the RFC 7432 §6.3 bundle route shape — one EVI (RD 65000:100, RT 65000:100) with two bridge domains under distinct non-zero Ethernet Tags (10 → VNI 10010, 20 → VNI 10020) including **the SAME MAC address under both tags** — as Type 2 MAC/IP + Type 3 IMET routes. 26/26: the RR keys the same (RD, MAC) under two tags as **two distinct RIB entries** (no (VNI, MAC) collapse) with the tags surfaced via `rbgp evpn`; distinct per-tag IMET entries; the sink holds all four reflected route keys; the tag-10 Type 2 carries ORIGINATOR_ID / CLUSTER_LIST and both Type 2 NLRIs are **tag-verbatim** (RD admin/assigned, 4-byte Ethernet Tag, MAC, IP, label field-equal on the sink's re-decoded NLRI); withdrawing the tag-10 Type 2 removes exactly that entry everywhere (the tag-20 twin and both IMETs survive); the RR has no VXLAN netdevs. **Hosted CI** in `.github/workflows/interop.yml`. | Stock `gobgp:interop` image |
| GoBGP | 4.13.0 | `tests/interop/m118-evpn-bundle-vtep-gobgp.clab.yml` | CI qualification (M118) | VLAN-aware bundle VTEP origination and receive | Two members share RT 65000:100 with tags 10/20, per-member RDs and VNIs 10010/10020 on one VLAN-aware bridge. GoBGP decodes the same locally learned MAC and each IMET; the oracle checks every NLRI field, the shared RT and per-member PMSI VNI. Received same-MAC routes program the matching VLAN-scoped FDB rows. Foreign tag/VNI, non-zero ESI, EAD-per-EVI and non-zero-tag Type 5 negatives assert exact drop reasons and no unsupported FDB/route install. Withdrawing tag 10 preserves tag 20. This synthetic leg proves decoded wire fields and local receive programming; vendor import semantics and cross-VTEP forwarding are covered by the separate [M119 local receipt](artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md). **Hosted CI** in `.github/workflows/interop.yml`, with one attempt and retained observations. | Pinned `gobgp:v4.13.0-m118` image |
| GoBGP ×4 | 4.13.0 + M122 FSM trace | `tests/interop/m122-evpn-gr-rr-gobgp.clab.yml` | CI qualification (M122) | EVPN Types 1–5 route-reflector GR helper, EoR sweep and LLGR expiry (RFC 4724 + RFC 9494). A GoBGP source feeds the rustbgpd RR and three GoBGP receivers over `l2vpn_evpn` only, with no VTEP or dataplane configuration. Captured OPENs verify LLGR on the source and original client and its absence from the new iBGP and eBGP receiver OPENs. The source injects ten EVPN paths across route Types 1–5 and is killed: all ten are held stale and the client receives no withdrawal. The restarted source re-sends five and its End-of-RIB sweeps the other five. A second kill holds five stale, promotes them to LLGR-stale, and expires them, with the stale gauge returning to zero. At promotion, the non-LLGR iBGP receiver gets all five types with `LLGR_STALE`, `NO_EXPORT` and `LOCAL_PREF` 0. The non-LLGR eBGP receiver sees five withdrawals. Raw OPEN/EoR witnesses are retained as job artifacts. | — | None; the client session does not flap |
| Nokia SR Linux | 26.7.2 | `tests/interop/m119-evpn-bundle-vtep-srlinux.clab.yml` | [Tested (M119, local; 2026-10-10 receipt on 25.10.1)](artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md) | VLAN-aware bundle VTEP origination, vendor import and forwarding | Direct iBGP between two VTEPs; tags 10/20 share an RT with distinct RDs/VNIs and the same host MAC in both members. Exact route-to-attribute-set checks, SR Linux MAC-VRF/VXLAN BUM destinations, and Linux VLAN/FDB/flood rows pass. Empty host neighbor tables precede every bidirectional ARP-driven ping. Remote tag-10 member withdrawal preserves tag 20; restore recovers forwarding. Local tag-10 MAC withdrawal preserves both IMETs and tag 20. Complete FDB restoration and zero session flaps are checked. Local-only, single-homed L2/global VNIs; EVPN VTEP behavior remains alpha. | Pinned SR Linux digest and replayable raw observations in the receipt; no hosted vendor lab or scale claim |
| Nokia SR Linux | 26.7.2 | `tests/interop/m120-evpn-bundle-irb-srlinux.clab.yml` | [Tested (M120, local; 2026-10-11 receipt on 25.10.1)](artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md) | Interface-less IRB on VLAN-aware bundle members | Single-homed tags 10/20 retain L2 identities while ESI-zero, tag-zero Type 5 routes use separate L3VNI 50120. Exact daemon/vendor routes and Linux state, routed probes with fresh ARP, captured L3VNI/Router MAC, selective prefix withdrawal/restoration, rejected mode reload and member unlink/relink pass. Complete RIB/FDB restoration and no session flap are checked. SVI/VRF/L3 devices are manually provisioned; EVPN VTEP/IRB behavior remains alpha. | Pinned SR Linux digest and retained raw observations; local-only, no hosted or scale claim |
| **Nokia SR Linux** + GoBGP | 26.7.2 + 4.12.0 | `tests/interop/m82-evpn-bundle-srlinux.clab.yml` | Tested (M82, local lab) | ADR-0092 EVPN VLAN-Aware Bundle vendor ground truth — **rustbgpd's first vendor-NOS interop receipt** | Four-node topology: SR Linux VTEP -> rustbgpd RR -> GoBGP sink (+ an access-side link partner). SR Linux runs two mac-vrf bridge domains in its VLAN-aware-bundle control-plane interoperability mode (`protocols bgp-evpn bgp-instance 1 routes bridge-table vlan-aware-bundle-eth-tag 10 / 20`, shared RT target:65000:100, VNIs 10010/10020, the same static MAC in both bridge domains) and originates real vendor Type 3 IMET + Type 2 MAC routes with non-zero Ethernet Tags. 20/20: session Established; the RR holds per-tag IMET entries and the same MAC keyed under tags 10/20 as distinct entries with per-tag VNI labels; the sink holds all four reflected keys, the tag-10 Type 2 carries ORIGINATOR_ID = SR Linux and CLUSTER_LIST = the RR cluster-id, and both Type 2 NLRIs are tag-verbatim; deleting the bd10 static MAC on SR Linux withdraws exactly the tag-10 Type 2 end-to-end. SR Linux quirks: one EVI per mac-vrf enforced (the bundle identity rides the shared RT + eth-tag, per-BD RDs), and the session needs an explicit `transport local-address` or SR Linux sources/accepts only on the system0 address. Local-only (SR Linux image ~750 MB compressed); the CI-gated proof is the synthetic leg above. | Fixture pins `ghcr.io/nokia/srlinux:26.7.2@sha256:0096fe3ebcafabb7253492e2060425fe027a168e0e066766d1e85efbb0b48be8`; historical M82 result unchanged |
| BIRD 2 + GoBGP + FRR + StayRTR | BIRD 2.20.1, GoBGP 4.13.0, FRR 10.7.1, StayRTR | `tests/interop/m83-routeserver-multistack.clab.yml` | Tested (M83) | RFC 7947 route-server profile, multi-stack — the ADR-0101 proof-ladder closer | rustbgpd is the route server (AS 65500) for three member stacks with `route_server_client` + `role = "route_server"` per member, a dedicated reduced IPv4 lab hygiene/ROV projection (`.rpol` + TOML mixed), and a StayRTR RTR fixture. RFC 6598 and TEST-NET-3 remain usable only as deterministic lab probes; M83 does not exercise the public example's dated dual-stack special-purpose snapshot. 55 assertions: **transparency** on all three client views AND at byte level via tshark on the RS↔BIRD link (no 65500 in any AS_PATH segment, NEXT_HOP = originator verbatim, unfiltered MED + standard/large communities verbatim on the wire); a **BIRD-only inbound MED-discard boundary** whose pre-SIGHUP raw UPDATE retains MED 120 + community 65001:111 while the normalized RIB, GoBGP downstream view, and FRR view omit MED but preserve standard and Large Communities, with a positive per-peer/type metric delta; RFC 9234 **OTC** attached toward members (attribute 35 on the wire, `BGP.otc` on BIRD, FRR JSON); **per-member policy views** (a deny chain scoped to one member, `rbgp rib advertised` agreeing per member); **ROV** reject-at-import with `rbgp policy explain` naming the deciding term; the **RFC 7947 §2.3 path-hiding contrast** — the FRR member whose export chain denies the Loc-RIB best receives NOTHING in single-best mode (pinned), receives the runner-up after a live `per_client_best` flip (sed + SIGHUP + session bounce), with `rbgp rib advertised --explain` walking the per-client candidate ladder (“candidate 1 of 2 denied … runner-up advertised”), and the Add-Path member holds BOTH candidate paths; runner-up withdraw converges to nothing; EoR-after-flood ordering; withdraw propagation to both other stacks; session stability through a policy SIGHUP. **Caught product bug pre-CI:** `per_client_best` was dropped at the `build_transport_config` seam (parsed + validated + displayed in docs, never reached the session) — fixed in the same change, unit-pinned. First-AS relaxation per stack recorded in the script header (FRR needs per-neighbor `no enforce-first-as`; BIRD `enforce first as off`; GoBGP has none). BIRD syntax is checked with `bird -p` before startup; the FRR container image ID is matched to the pinned linux/amd64 manifest and its runtime must report exact `bgpd version 10.7.1_git` before assertions. A fresh local run on 2026-08-30 produced 57 PASS lines and 0 failures (the 50 numbered contract assertions plus readiness, injection, and inventory checks). On 2026-09-22 M83 gained an **unchanged re-send phase** (assertions 47-51): after steady state, a ROUTE-REFRESH toward BIRD (`SoftResetIn`) and a BIRD-initiated `birdc reload out` each make BIRD re-send its unchanged table — the route server's received-UPDATE counter for BIRD must rise, so the re-send is observed rather than assumed — and the per-client-best FRR member's `updatesRecv` and the Add-Path GoBGP member's received-UPDATE counter must both stay flat; a withdraw and re-announce of 203.0.113.0/24 from BIRD in the same phase must move each counter by at least two, so the zero is not vacuous. A local build whose unicast Adj-RIB-Out equality check also compared the receive timestamp failed both zero-UPDATE assertions; the fresh local run on 2026-09-22 produced 62 PASS lines and 0 failures. After the BIRD 2.19.3 re-pin, a fresh local run on 2026-10-13 again produced 62 PASS lines and 0 failures. **Hosted CI** in `.github/workflows/interop.yml`. The former M19 transparent-route-server smoke (FRR ×2) is retired: its no-ASN-prepend / NEXT_HOP-preservation assertions are a strict subset of the transparency assertions here, and its per-neighbor `no enforce-first-as` finding is recorded above. | `docker build -t bird:v2.20.1-m83 -f tests/interop/Dockerfile.bird2 tests/interop` (BIRD 2.20.1 + tshark); `Dockerfile.gobgp-v47` with pinned GoBGP 4.13.0 version/checksum arguments; `docker pull quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2` (FRR 10.7.1, linux/amd64) |
| FRR (3x) | 10.7.1 | `tests/interop/m25-md5-gtsm-frr.clab.yml` | Tested (M25) | TCP MD5 + GTSM / TTL security | Two static peers cover MD5 and GTSM separately; an IPv6 dynamic accepted socket requires both and proves each negative independently | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m26-cease-frr.clab.yml` | Tested (M26, hosted CI) | Cease/Max-Prefixes subcode 1 | max_prefixes=2, FRR sends 3 | Cease/Maximum Number of Prefixes Reached |
| FRR (bgpd) ×2 | 10.7.1 | `tests/interop/m26-cease-frr.clab.yml` | Tested (M26, hosted CI) | Max-prefix non-teardown actions: `block` recovery by ROUTE-REFRESH replay, and `warning` | Two further FRR peers in the M26 lab, each with `max_prefixes_ipv4_unicast = 3`; the daemon exports nothing so every peer is an independent inbound cell. **`block`:** FRR fills the bound, then advertises two more prefixes one at a time. The first three stay installed and the two later arrivals are withheld (`bgp_max_prefix_blocking` = 1, one `bgp_max_prefix_blocked_total` episode, `inbound_prefix_limits[]` reports `inbound_prefix_limit_reached`). Withdrawing a withheld prefix frees no slot and requests nothing. Withdrawing an accepted prefix takes usage under the bound: FRR counts exactly one ROUTE-REFRESH received, replays its Adj-RIB-Out, and the withheld prefix it still advertises is installed. The daemon's flap and NOTIFICATION counters and FRR's connection counters never move. **`warning`:** five prefixes against the bound of three are all accepted, with one `bgp_max_prefix_warning_total` increment and one `max_prefix_warning` session event. | FRR answers a plain ROUTE-REFRESH by re-sending prefixes it had already advertised, which is what returns a withheld prefix without a session reset |
| FRR (2x) + RTR v2 | 10.7.1 | `tests/interop/m27-aspa-rtr2.clab.yml` | Tested (M27, hosted CI) | ASPA/RTR v2: validation states, best-path preference | Python RTR v2 mock server (StayRTR lacks ASPA); 2 FRR peers for best-path tiebreak | — |
| FRR + RTR v2 | 10.7.1 | `tests/interop/m59-aspa-roles-rtr2.clab.yml` | Tested (M59, hosted CI) | Role-aware ASPA: downstream (customer-cone) validation (draft-ietf-sidrops-aspa-verification-34 §5.6, ADR-0049) | rustbgpd (AS 65001) configures a local BGP Role of `customer` toward the FRR peer (AS 65003, its provider), so routes received from it are verified with the **downstream** procedure rather than upstream (M27 covers the roleless/upstream half). FRR advertises two prefixes with crafted AS_PATHs and the Python RTR v2 mock feeds ASPA records that make one downstream-Valid and one downstream-Invalid: `192.168.20.0/24` `[65003, 65011, 65010]` → an unbroken up-ramp ⇒ `aspaState = valid`; `192.168.21.0/24` `[65003, 65007, 65008]` → neither up- nor down-ramp covers (65008 and 65003 each attest only 65099) ⇒ `aspaState = invalid`. Driver asserts both verdicts via `RibService/ListReceivedRoutes`. **Hosted CI** in the combined cheap-protocol job. | — |
| FRR + Routinator + StayRTR + RTR v2 | FRR 10.7.1, Routinator 0.16.2, StayRTR v0.6.4 | `tests/interop/m84-rtr-multicache.clab.yml` | Tested (M84, hosted CI) | Multi-cache RTR/ASPA epoch conformance — the 8210bis per-cache `CacheEpoch {version, session_id, serial}` model under real caches | rustbgpd runs three RTR caches at once: **Routinator** (real RTR v2, run offline and deterministic via `--no-rir-tals` + a SLURM local-assertion file), **StayRTR** (real RTR v1-only), and the in-repo **Python phased RTR v2 server** (the only ASPA source in this fixture: StayRTR has no ASPA support and Routinator's SLURM file adds only a prefix assertion). An FRR peer advertises probe prefixes whose validation states make each cache's data observable end-to-end. 37/37: **initial load** — one EoD-validated full table per cache, merged `bgp_rpki_vrps` / `bgp_aspa_records` exact, per-cache VRPs proven via `validationState` (valid / invalid / not_found); **v2→v1 fallback** — StayRTR answers a v2 Reset Query with a version-0 Error Report, the client lands the shipped fallback and loads the cache's data at v1; **v1-cache restart** — restarting StayRTR makes it answer the resumed session's Serial Query with an Error Report code 0 ("Session ID mismatch"), which the client treats as the Cache Reset 8210bis §5.3 specifies for a session the cache no longer has: it drops the epoch, resynchronizes at v1 without re-probing v2 (the fallback count must not move), and a 0.5 s poller proves the stayrtr-backed route never leaves `valid`; **cache reconnect** — `docker restart` of Routinator rotates the server session, the client's stale Serial Query draws a Cache Reset and it resynchronizes onto the new session's EoD while a 0.5 s poller proves the routinator-backed route never flaps off `valid`; **incremental epoch advance** + **ASPA provider-set REPLACE** (valid → invalid — a merge would stay valid) + **empty-provider withdrawal** (record removed, `aspaState = unknown`), all ridden on Serial Queries with zero full-table resyncs; **same-session serial regression** — the phased server rolls its serial back under the client, which must reject the regressed EoD, resync with exactly ONE Reset Query, purge the phase-2 VRP (back to `not_found`), and leave the other caches' data intact. **Hosted CI** as a standalone `interop.yml` job; the retry harness destroys and redeploys a fresh lab per attempt — the scenarios restart caches, so a used lab must never be reused. | Both cache images are digest-pinned in the topology (Routinator 0.16.2, StayRTR 0.6.4). The two real caches answer a Serial Query for a session they no longer have in different ways, and the job pins both: Routinator sends a Cache Reset PDU, StayRTR sends an Error Report code 0 and closes. Both are handled as the same event — resynchronize with a Reset Query, retain the held data meanwhile — so neither restart flaps validation. |
| BIRD 2 (×2) | 2.20.1 | `tests/interop/m85-rr-bird.clab.yml` | Tested (M85) | RR core reflection + GR helper truth against BIRD clients (RFC 4456 + RFC 4724) | rustbgpd RR (cluster-id 10.85.0.1) with two BIRD 2.20.1 clients and one rustbgpd client, ipv4+ipv6 unicast over one v4-transport session each. 33 assertions: v4+v6 reflection between the BIRD clients and to the rustbgpd client (its own `rbgp rib`), ORIGINATOR_ID/CLUSTER_LIST in BIRD's `show route all` view, no reflect-back to the originator (`rbgp rib advertised` + BIRD table), and BIRD's REAL two-sided GR capability shape: client 1 runs `graceful restart on` (AFs listed in the capability) — kill -9 leaves its routes **stale-preserved** on the RR (`bgp_gr_stale_routes`, zero withdraws toward survivors) until re-establish + EoR sweeps; client 2 uses BIRD's default graceful-restart-aware configuration (no preserved address families); its kill must produce immediate withdraws (nothing preserved). The driver checks negotiated GR state for client 1's view of rustbgpd and the preservation outcomes; it does not decode client 2's OPEN capability. Both clients are preflighted against the exact runtime before either daemon starts. **Hosted CI** in `.github/workflows/interop.yml`. BIRD quirk caught on the wire: it evaluates the ipv6 export next hop at session establishment, and a still-tentative interface address (IPv6 DAD) makes it emit an MP_UNREACH withdraw for its own prefix and never retry — lab v6 addresses are assigned `nodad`. | `docker build -t bird:v2.20.1-m85 -f tests/interop/Dockerfile.bird2 tests/interop` (checksum-built BIRD 2.20.1 + tshark) |
| BIRD 2 | 2.20.1 | `tests/interop/m93-required-families-bird.clab.yml` | Tested (M93, hosted CI) | Required-family OPEN enforcement (RFC 5492) | IPv4-only BIRD is rejected with exact OPEN 2/7 Data containing only the missing IPv6 capability; an explicit dual-stack restart succeeds, then clearing the requirement and restarting IPv4-only proves legacy partial negotiation. The driver preflights the exact BIRD runtime. | Shares the checksum-built M85 BIRD image/job. |
| FRR + BIRD 2 | FRR 10.7.1 + BIRD 2.20.1 | `tests/interop/m95-rfc8212-presence-frr-bird.clab.yml` | Tested (M95, hosted CI) | ADR-0112 live RFC 8212 import policy-presence transitions | rustbgpd runs `[global] ebgp_requires_policy = true` with two eBGP peers that differ in one property: FRR advertises RFC 2918 Route Refresh, BIRD 2.20.1 runs `enable route refresh off` and genuinely omits the capability from its OPEN (asserted from each speaker's own view before anything else runs, so neither half can go vacuous). 31/31 across four SIGHUP phases. **Phase 1** removes the global `import_chain` while both peers inherit it, making one edit a two-peer presence transition: it is rejected whole — the log names BIRD, the missing capability, the clear/reconnect remediation, and `no peer was modified`, and FRR (which would have converged happily alone) keeps all three routes, its `PRESENT` verdict, and its session. **Phase 2** pins BIRD's own content-equal chain (an edit that moves no chain, so the no-capability peer takes it untouched) and then repeats the removal, now a single-peer transition: rustbgpd sends a real ROUTE-REFRESH to FRR, FRR re-advertises, the reserved deny drops all three routes, and the verdict reads `MISSING` with BIRD undisturbed. **Phase 3** restores the chain and the three routes come back — the deny retained nothing and FRR has no independent reason to re-advertise, so the Route Refresh is the only thing that could have asked. **Phase 4** kills FRR's bgpd so the RIB holds its routes as graceful-restart stale, and the phase-2 edit is then deferred with the retained count and closed `policy_state_non_established` outcome named, leaving the prior verdict paired with the retained routes. Phases 1 and 2b are each other's discriminator: identical edit shape and identical capable peer, opposite outcomes, differing only in whether the incapable peer is in the transition set. No session flaps in any phase (`flapCount` + `uptimeSeconds`). The driver preflights the exact BIRD runtime. **Hosted CI** in `.github/workflows/interop.yml`. | Shares the checksum-built M85 BIRD image/job. |
| ExaBGP source + independent OLD-speaker sink | ExaBGP 5.0.15 | `tests/interop/m94-as4-migration-exabgp.clab.yml` | Tested (M94, hosted CI) | RFC 6793 AS4 path and aggregator migration across legacy sessions | A digest-pinned real ExaBGP process with `asn4 disable;` originates exact type 2 `[65010, 23456]`, type 17 `[65010, 4200000194]`, type 7 `23456:10.94.0.2`, and type 18 `4200000294:10.94.0.2` payloads through a bounded byte-transparent Python relay. Both rustbgpd sessions negotiate without ASN4. The 13/13 receipt proves the accepted route reaches the RIB as `[65010, 4200000194]`, while type 2 `[65010, 23456]` plus type 17 `[65010, 4200000094]` on a second route reconstructs the high local ASN and is rejected as an AS-path loop. An independent Python OLD speaker decodes rustbgpd's exact matching type 2/17 and type 7/18 egress. Source withdrawal reaches the sink and removes the received route while both sessions remain Established. **Hosted CI** in `.github/workflows/interop.yml`. | ExaBGP is the real OLD source, not the receiving oracle: 5.0.9 rejects its own valid legacy AS4 output. The egress witness is an independent bounded Python OLD speaker using the pinned image only for its runtime. |
| OpenBGPD (×2) | 9.3 (portable) | `tests/interop/m86-rr-openbgpd.clab.yml` | Tested (M86) | RR core reflection + GR truth against OpenBGPD clients (RFC 4456 + RFC 4724) | Same 4-node shape as M85 with OpenBGPD 9.3 clients (reviewed multi-platform index digest; hosted CI verifies the exact linux/amd64 leaf and image config, while the driver preflights both sleeping containers against the local pinned image and exact `OpenBGPD 9.3` runtime before either daemon starts; `fib-update no`, kernel glue routes for next-hop validity). 27 assertions: v4+v6 reflection between the bgpd clients (`bgpctl -j show rib`) and to the rustbgpd client, ORIGINATOR_ID/CLUSTER_LIST in `bgpctl -j show rib detail` attributes, no reflect-back, rustbgpd's GR offer visible to bgpd with the RFC 8538 graceful-notification bit and GR negotiated for both families, and OpenBGPD's restart-side behaviour: a bgpd kill -9 produces immediate withdraws to the surviving clients, zero stale on the RR, clean reconvergence on restart (the helper-only OPEN shape is a manual observation, not captured by this driver). **Hosted CI** in `.github/workflows/interop.yml`. OpenBGPD quirks: announcing a v6 prefix over the v4 session needs a second per-AF `local-address` or bgpd drops it at update generation ("generating update failed"); the alpine image's busybox `ip` has no `nodad`, so DAD is disabled via sysctl. | `docker pull openbgpd/openbgpd@sha256:376cbae443397809c6325e23b4292ed7cd22a297db6bc52136b4e2f74da09e9b` |
| GoBGP + BIRD 2 | 4.13.0 + 2.20.1 | `tests/interop/m87-exact-export-rejection.clab.yml` | Tested (M87) | Exact-export rejection and stale-route withdrawal at the classic message ceiling | GoBGP first advertises a small route, then implicitly replaces it with a legal 4,095-byte UPDATE containing exactly 337 Large Communities. A BIRD-sink-only export policy adds one Large Community, and rustbgpd's production encoder reports the resulting 4,107-byte candidate against BIRD's negotiated 4,096-byte ceiling. The receipt proves the source route reached the Loc-RIB with the exact bare attribute shape, `message_too_long` increments once, BIRD withdraws the previously advertised route, Adj-RIB-Out excludes it, explain stops at `exact_export_rejected`, and a small replacement recovers without a BIRD-session flap. Both source withdrawal and the independent BIRD view converge cleanly. **Hosted CI** in `.github/workflows/interop.yml`, paired with M73's pinned GoBGP 4.13 image build. | BIRD explicitly disables Extended Message; transparent route-server mode requires `enforce first as off` and recursive next-hop glue. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m28-dynamic-frr.clab.yml` | Tested (M28, hosted CI) | Dynamic prefix-based neighbors | No static neighbor — FRR auto-accepted via `[[dynamic_neighbors]]`; leaves the neighbor list on disconnect | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m29-evpn-rr-frr.clab.yml` | Tested (M29, hosted CI) | EVPN Route Reflector capability sanity (RFC 7432) | L2VPN/EVPN capability + session + gRPC `ListBestEvpnRoutes`. | — |
| FRR (bgpd, 2×) | 10.7.1 | `tests/interop/m30-evpn-type2-frr.clab.yml` | Tested (M30, hosted CI) | EVPN Type 2 MAC reflection end-to-end (RFC 7432 §7.2) | 3-node topology with kernel VXLAN + bridge per VTEP; MAC injected via `bridge fdb add` on VTEP-A propagates through rustbgpd RR to VTEP-B within ~30 s; asserts ORIGINATOR_ID + CLUSTER_LIST on the reflected Type 2 route, next-hop preservation, VNI label (VXLAN tunnel-type fallback), and withdrawal propagation | CI-gated alongside M29 (`.github/workflows/interop.yml`) |
| FRR (bgpd) | 10.7.1 | `tests/interop/m30b-evpn-type5-frr.clab.yml` | Tested (M30b, manual) | EVPN Type 5 IP Prefix Route origination (RFC 9136) | Single-VTEP topology with kernel VRF + L3VNI + bridge + SVI + VXLAN. FRR's `vrf1` (L3VNI 100) advertises 192.0.2.1/32 as a Type 5 NLRI with explicit RD/RT 65000:100; rustbgpd's gRPC `ListBestEvpnRoutes` surfaces the route with correct RD, prefix, next-hop, VNI label, RT extended community, and VXLAN encap (`tunnel_type=8`); `ip addr del` on the VRF loopback propagates as a withdrawal. RR-reflection of Type 5 (2-VTEP variant) tracked as M30c follow-up. | Manual only — never wired into a hosted job; its bidirectional successor M39 covers the hosted-CI Type 5 path (the historical vrf-module blocker is solved by `linux-modules-extra` in the `kernel-dataplane` workflow, so hosting M30b would be possible but is redundant with M39) |
| FRR (bgpd, 3×) | 10.7.1 | `tests/interop/m31-evpn-mac-mobility-frr.clab.yml` | Tested (M31, manual) | EVPN MAC mobility + sticky preservation (RFC 7432 §15.1, §7.7) | 4-node topology (RR + 3 VTEPs). MAC moved from VTEP-A to VTEP-C; VTEP-B's best path flips and Mobility sequence strictly increments. Sticky MAC on VTEP-A is not displaced by non-sticky on VTEP-C. | — |
| FRR (bgpd, 3×) | 10.7.1 | `tests/interop/m32-evpn-multihome-frr.clab.yml` | Tested (M32, manual) | EVPN multi-homing Type 1 EAD + Type 4 ES reflection (RFC 7432 §8) | VTEP-A and VTEP-C share an ESI on a bond ES interface (same `evpn mh es-id` + `es-sys-mac`); VTEP-B observer sees both VTEPs' Type 4 ES and Type 1 EAD routes through the RR; the reflected Type 4 route from VTEP-A is asserted to carry ORIGINATOR_ID + CLUSTER_LIST. RR does not execute DF election — just reflects inputs. | — |
| In-tree synthetic load | in-tree HEAD | `tests/interop/m32b-evpn-ead-synthetic.clab.yml` | Tested (M32b, manual) | EVPN Type 1 EAD-per-EVI reflection with synthetic ESI (no kernel bond) | Manual-only sibling to M32, and a **synthetic load smoke, not interop**: all three nodes are `rustbgpd:dev`, no third-party peer participates. Its value is different — the only harness driving 500 Type 1 EAD-per-EVI routes at 2000/s through the RR, measuring convergence (6.25 s initial, 11.3 s stable, 0 parse errors). Stays manual: its `initial convergence under 30s` gate is load-sensitive on a shared runner (the observed ~5× margin suggests it would hold, but a red would measure the runner, not the code). | — |
| In-tree evpn-load (2 testers + 1 monitor) | in-tree HEAD | `tests/interop/m33-evpn-scale.clab.yml` | Tested (M33, manual) | EVPN RR scale validation — 50k Type 2 routes + 60 s of 1000/sec churn | 2 synthetic iBGP testers originate 25k Type 2 each via the in-tree `bench/evpn-load` generator; monitor counts reflected UPDATEs and asserts initial convergence < 60 s, post-churn count within ±tester-batch (40) of 50,000, observed withdrawal events ≥ ½·`CHURN_RATE`·`CHURN_DURATION` (proves churn actually fired), tester peers stay Established without flaps, and gRPC health survives. No third-party daemon in the measurement path. | — |
| FRR (bgpd) | 10.7.1 | `tests/interop/m34-policy-soft-reset-frr.clab.yml` | Tested (M34, hosted CI) | SIGHUP policy soft-reset auto-fire | Single-peer plain BGP topology. FRR advertises 3 prefixes; rustbgpd starts with permit-all named policy + chain. Test SIGHUPs a config that adds `deny 192.168.1.0/24` to the same definition and asserts (a) the session stays Established (no flap — auto-refresh path issues a Route Refresh, not a session reset), and (b) 192.168.1.0/24 is removed from the RIB while the other two prefixes remain. Guards the auto-fire inside `PeerManager::update_runtime_policies` — a permit→deny edit on an established peer's effective import chain previously silently left forbidden routes flowing. | CI-gated alongside M29/M30 (`.github/workflows/interop.yml`) |
| FRR (bgpd) | 10.7.1 | `tests/interop/m35-graceful-shutdown-frr.clab.yml` | Tested (M35) | RFC 8326 BGP Graceful Shutdown — both legs end-to-end | Single-peer topology. **Receiver leg**: FRR's outbound route-map tags `192.168.1.0/24` with the `GRACEFUL_SHUTDOWN` community (`65535:0`); rustbgpd's `[global] honor_graceful_shutdown = true` appends an implicit chain-tail rule that demotes `local_pref` to 0. Test asserts (a) the tagged prefix carries the community in `ListReceivedRoutes`, (b) the untagged prefix doesn't, (c) the tagged prefix has `local_pref_attr = 0` (explicit attribute, proving the implicit rule fired — distinguishing from EBGP's no-LOCAL_PREF default), and (d) the untagged prefix has no `local_pref_attr`. **Initiator leg**: test injects `172.16.0.0/24` *first* (steady state, no community), then toggles `NeighborService.SetGracefulShutdown { enabled: true }` via gRPC with no route churn; FRR's `show ip bgp ... json` must show the now-existing path with `community.list ⊇ ["gracefulShutdown"]` (or numeric `65535:0`). This proves `RibUpdate::RefreshPeerOutbound` actually force-emits routes already in `AdjRibOut` (bypasses the equality suppression). **Clear leg**: toggle off via the same gRPC path, again no delete+re-add; FRR no longer sees the community. Defends both RFC 8326 §4 receiver behavior and §3 initiator behavior on the wire, including the runtime toggle-after-advertise path. | CI-gated alongside M29/M30/M34 (`.github/workflows/interop.yml`) |
| FRR (bgpd) | 10.7.1 | `tests/interop/m35b-graceful-shutdown-flowspec-frr.clab.yml` | Tested (M35b) | RFC 8326 initiator leg on FlowSpec | Single-peer FlowSpec topology. Test injects an IPv4 FlowSpec rule first, verifies FRR receives it in steady state, toggles `NeighborService.SetGracefulShutdown { enabled: true }` without delete+re-add, then captures the BGP UPDATEs on the wire inside the FRR container and asserts the existing rule is re-emitted with the GRACEFUL_SHUTDOWN community (`0xffff0000`). Toggle-off captures the clear-side re-emit and asserts the community is gone. Pins the FlowSpec outbound advertise site for `attach_graceful_shutdown_if_enabled`. The on-the-wire approach is necessary because FRR 10.7.1's FlowSpec JSON/text views do not expose standard communities; the capture is a per-(src,sport,dst,dport) TCP-stream-reassembling Python parser (`AF_PACKET` raw socket on `eth1`) that buffers each flow's payload and only counts complete BGP UPDATEs from the head of the buffer, so a community attribute that lands across a TCP segment boundary doesn't cause the test to flake under CI load. | CI-gated alongside M29/M30/M34/M35 (`.github/workflows/interop.yml`) |
| FRR (bgpd) | 10.7.1 | `tests/interop/m35c-graceful-shutdown-evpn-frr.clab.yml` | Tested (M35c) | RFC 8326 initiator leg on EVPN | Single-peer L2VPN/EVPN topology. Test injects an EVPN Type 2 route first, verifies FRR receives it in steady state, toggles `NeighborService.SetGracefulShutdown { enabled: true }` without delete+re-add, then captures the BGP UPDATEs on the wire inside the FRR container and asserts that at least one captured BGP UPDATE carries the GRACEFUL_SHUTDOWN community bytes (`0xffff0000`) while FRR keeps the Type 2 route. Toggle-off captures the clear-side re-emit and asserts no captured UPDATE carries the community. The capture is not bound to a specific NLRI. Pins the EVPN outbound advertise site for `attach_graceful_shutdown_if_enabled`. Uses the same per-flow TCP-stream-reassembling Python capture as M35b — FRR's L2VPN EVPN JSON view likewise does not expose standard communities, so packet capture (with TCP reassembly so a community split across segments still parses cleanly) is the only reliable wire-level check. | CI-gated alongside M29/M30/M34/M35 (`.github/workflows/interop.yml`) |
| FRR (bgpd) | 10.7.1 | `tests/interop/m41-blackhole-frr.clab.yml` | Tested (M41) | RFC 7999 BLACKHOLE receiver scoping + bounded FIB discard | Single-peer EBGP topology. The original tagged host, untagged host, and tagged broad-prefix assertions remain. After `.66` installs, FRR dynamically announces tagged `.68`; the one-row cap reports `active_limit_exceeded`. Withdrawing `.66` frees capacity before admission, `.68` transitions to `install_rate_limited`, and bounded polling proves automatic retry installs it without a new RIB event (the paused-time unit actor proof separately pins the exact token wake ahead of the 30 s periodic backstop). Cleanup withdraws `.68`. Kernel presence/removal and BLACKHOLE + NO_ADVERTISE scoping remain asserted throughout. **In CI** on non-documentation pushes to `main` and on lab-relevant PRs via `.github/workflows/interop.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m42-fib-runtime-frr.clab.yml` | Tested (M42) | ADR-0061 opt-in general unicast Linux FIB runtime | Single-peer EBGP topology. FRR advertises `203.0.113.42/32` and `198.51.100.0/24`; rustbgpd runs with `[[fib_tables]] name="edge", table_id=1000, metric=200, families=["ipv4_unicast"]`. The driver asserts `ListFibRoutes` reports the selected host route as `installed/owned`, the rustbgpd container's table 1000 has `203.0.113.42 via 10.0.0.2 proto bgp metric 200`, an existing `proto static` table-1000 row for `198.51.100.0/24` is preserved and reported as `rejected/foreign_route_exists`, FRR withdrawal removes only the daemon-owned route, and SIGTERM-triggered coordinated shutdown drains the owned route while preserving the foreign row. The privileged netns selector also covers owned drift and unresolved-next-hop recovery: a desired row is absent and reported `unresolved/next_hop_unresolved` until a covering route appears, then installs on the route notification. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml` on lab-relevant PRs, non-documentation pushes to `main`, and manual dispatch on GitHub-hosted `ubuntu-latest` runners. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m58-fib-table-crud-frr.clab.yml` | Tested (M58) | ADR-0061 runtime `[[fib_tables]]` CRUD over gRPC / CLI | Companion to M42's startup-configured table path. The driver starts with one configured table, then drives `SetFibTable`, `DeleteFibTable`, and `ListFibTables` against a real kernel through `grpcurl` RPC calls: add a second table and observe back-fill, change the table metric (300→350) and observe old rows withdraw plus new rows install, restart and prove the persisted table survives, delete a table and prove only that table's daemon-owned rows withdraw, and assert `NOT_FOUND` for deleting a missing name. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m57-orf-frr.clab.yml` | Tested (M57) | ADR-0075 receive-side Address-Prefix ORF (RFC 5291/5292) | rustbgpd (AS 65001) is the route server with `prefix_orf_receive = true` for the FRR neighbor; three prefixes are injected into its Loc-RIB via `InjectionService.AddPath`. FRR (AS 65002) has `capability orf prefix-list both` and an inbound `prefix-list ORF-IN in` permitting only `10.10.1.0/24` configured; the driver asserts only the behavioural outcome. **Phase 1:** the driver asserts FRR receives *only* `10.10.1.0/24` after its ORF is configured. **Phase 2:** the prefix-list is widened to permit-all and the ORF is re-sent via `clear bgp 10.0.0.1 in prefix-filter`; the driver asserts FRR then receives all three prefixes. The driver does not decode the ORF wire messages, capability 64, or the §6 gate. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| FRR (bgpd) | 10.7.1 | tests/interop/m64-ipv6-only.clab.yml | Tested (M64) | IPv6-only peering — session with disable_ipv4_unicast negotiating only IPv6 unicast | rustbgpd peers with an FRR 10.7.1 peer over an IPv6-only session; only IPv6 unicast is negotiated (no IPv4 AFI/SAFI). **Hosted CI** in .github/workflows/interop.yml. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m63-stalled-rib-hold-timer.clab.yml` | Tested (M63) | ADR-0078 inbound transport→RIB backpressure — hold-timer survival under a stalled RIB | Single-peer EBGP topology with hold_time 9 s (keepalive 3 s) on both sides. rustbgpd starts with two test-only fault-injection envs: `RUSTBGPD_TEST_RIB_INGEST_STALL_MS=12000` (the RIB manager sleeps 12 s before handling each `RoutesReceived` batch) and `RUSTBGPD_TEST_RIB_CHANNEL_CAPACITY=2` (shrinks the transport→RIB channel so a modest flood saturates it). FRR floods 4000 /32 Null0 statics in 8 waves of 500 spaced 2 s apart — the wave spacing lower-bounds the UPDATE batch count regardless of NLRI packing, so the guaranteed stall (≥ 96 s) dwarfs 2× the negotiated hold time and ≥ 4 batches overflow the 2-slot channel, parking the session task on the blocking delivery for longer than the hold time per batch. The driver asserts: the session stays Established on both ends at 1 s grain through a 40 s survival window inside the stall (FRR via vtysh, capture-only-on-success; rustbgpd via `GetNeighborState`, where `stale=true` readings and RPC timeouts count as unknowns, not verdicts); `bgp_inbound_rib_backpressure_total` > 0 (the channel really filled and the block-never-drop path ran); after the drain the RIB holds **exactly** 4000 routes (the never-drop receipt); and zero flaps from both vantage points (`flap_count`, `bgp_session_flaps_total`, FRR `connectionsEstablished`/`connectionsDropped`). `bgp_hold_timer_rearmed_pending_input_total` is logged informationally only — normally nonzero in this shape, because the hold timer keeps running while the session is parked and each park outlasts the hold time, so it re-arms on FRR's pending input. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| FRR (bgpd) ×2 | 10.7.1 | `tests/interop/m50-fib-ecmp-frr.clab.yml` | Tested (M50) | ADR-0066 unicast multipath/ECMP FIB install | Two FRR peers in the same AS (65002), one per point-to-point link, each originate `203.0.113.50/32` with an identical `AS_PATH`. rustbgpd (AS 65001) runs with `[[fib_tables]] table_id=1000, metric=200, maximum_paths=2`. The driver asserts the rustbgpd container's table 1000 holds `203.0.113.50/32` as a kernel multipath route with both `nexthop via 10.0.0.2` and `nexthop via 10.0.1.2` (proto bgp, metric 200) and that `ListFibRoutes` reports two `next_hops`; then withdraws one FRR's prefix and asserts the route collapses to the single surviving gateway (one `next_hop`, no `nexthop` stanzas); then re-advertises and asserts the two-way ECMP returns. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) ×2 | 10.7.1 | `tests/interop/m52-fib-ecmp-relax-frr.clab.yml` | Tested (M52) | ADR-0066 multipath-relax (`[global].multipath_relax`) | Two FRR peers in **different** ASes (frr1 AS 65002, frr2 AS 65003) each originate `203.0.113.52/32`, so as seen by rustbgpd the paths have equal `AS_PATH` *length* (1) but different ASNs — exact-`AS_PATH` grouping would not bundle them. rustbgpd (AS 65001) runs with `maximum_paths=2` and `[global] multipath_relax=true`. The driver asserts the prefix installs into table 1000 as a kernel two-way ECMP route with both `nexthop via 10.0.0.2` and `nexthop via 10.0.1.2` (proving relax groups the different-AS paths) and that `ListFibRoutes` reports two `next_hops`; then withdraws frr2 (AS 65003) and asserts collapse to the frr1 survivor; then re-advertises and asserts the relaxed two-way ECMP returns. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) ×2 | 10.7.1 | `tests/interop/m53-bgp-unnumbered-frr.clab.yml` | Tested (M53) | ADR-0069 BGP unnumbered / IPv6 link-local peering | rustbgpd (AS 65001) peers with two FRR interface neighbors over IPv6 link-local only: no IPv4 addresses are present on the fabric links. Both FRR peers advertise `198.51.100.53/32` using RFC 8950 Extended Next Hop over separate link-local sessions. frr1 and rustbgpd both opt in to Link-Local Next Hop capability 77 (`neighbor fe80::1 capability link-local` / `link_local_next_hop = true`), so the driver asserts frr1 shows it advertised and received while frr2 receives it from rustbgpd but does not advertise it. The driver also asserts rustbgpd's neighbor status carries both scoped identities, `ListReceivedRoutes` sees two paths, the Linux table 1000 route installs as ECMP via `fe80::2 dev eth1` and `fe80::3 dev eth2`, and `ListFibRoutes` reports two next-hops; then it withdraws frr2 and asserts the route collapses to the eth1 survivor, re-advertises and asserts two-way ECMP returns. It also injects `192.0.2.53/32` through rustbgpd and asserts both FRR peers receive it with a link-local next-hop, proving outbound unnumbered MP_REACH. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) ×3 | 10.7.1 | `tests/interop/m53b-interface-only-frr.clab.yml` | Tested (M53b) | ADR-0142 interface-only discovery and scoped FIB | Two FRR `interface v6only remote-as external` peers send RAs on links with kernel EUI-64 link-local addresses. rustbgpd has `interface` and `remote_asn = "external"` without an address. The driver checks Established on both sides, inbound and outbound IPv4 over RFC 8950, two scoped FIB next hops, carrier-down session and path removal, and recovery after carrier restoration. A third FRR peer runs `no bgp ipv6-auto-ra` with a static link-local neighbor toward rustbgpd; the driver checks that it establishes with its address learned from its inbound connection, with no RA candidate, and that its IPv4 route installs through that scoped endpoint. FRR1 also runs `neighbor eth1 bfd`; the driver checks that single-hop BFD to the learned eth1 endpoint is Up on both sides. When FRR1 takes a new MAC, and so a new EUI-64 link-local address, the eth1 neighbor re-establishes on it after rustbgpd ends exactly one session of its own; any further down/up must be FRR closing its session without a NOTIFICATION, which FRR 10.7.1 can do right after it resolves the collision. It also keeps its `peer="interface:eth1"` series, reports the new address in `bgp_unnumbered_peer_address_info` and counts one change in `bgp_unnumbered_address_changes_total`. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m53c-same-address-frr.clab.yml` | Tested (M53c) | One link-local address on several interfaces | One FRR router has two parallel links to rustbgpd and the same MAC address on both ports, so the kernel generates the same EUI-64 link-local address on each. rustbgpd configures two neighbors with that address, scoped to `eth1` and `eth2`. The driver checks that both sessions establish as separate neighbors, that `198.51.100.53/32` installs as two-way ECMP through the same gateway on both devices, and that an injected route reaches FRR over both sessions. It then checks that route refresh toward the eth1 neighbor reaches only FRR's eth1 session; that carrier loss on eth2 removes only that neighbor and path and recovers; and that deleting the eth2 neighbor removes only its session, path and configuration record while the eth1 neighbor stays up, until a re-add restores ECMP. The eth1 session never flaps. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m53d-interface-only-shared-address-frr.clab.yml` | Tested (M53d) | ADR-0142 interface-only neighbors sharing one learned address | One FRR router has two parallel links to rustbgpd with the same MAC on both ports, so its Router Advertisements carry the same EUI-64 link-local source on each link. rustbgpd runs an interface-only neighbor per link with no BMP collector. The driver checks that both neighbors learn the one address and establish, that `198.51.100.53/32` installs as two-way ECMP through the same gateway on both devices, that carrier loss on either link removes only that neighbor and its path and recovers, and that the best path stays with the eth1 neighbor whichever session came up last. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) ×2 | 10.7.1 | `tests/interop/m53-bgp-unnumbered-spike.clab.yml` | Tested (M53 spike, manual) | ADR-0069 BGP unnumbered target-behavior observation | FRR↔FRR observation evidence for ADR-0069 — **no rustbgpd node in the topology**. The peers establish with no IPv4 address on the FRR-FRR link and exchange IPv4 routes with `fe80::/10` next hops. The capture pins a 32-byte IPv6 MP_REACH next hop; whether capability 77 appears is recorded as a log observation, not asserted. The production rustbgpd↔FRR gate is M53 above (hosted kernel-dataplane CI). **Must not gate PRs**: a red here would mean FRR changed, not that rustbgpd regressed. Re-run on FRR version bumps. |
| FRR (bgpd + bfdd) | 10.7.1 | `tests/interop/m51-bfd-frr.clab.yml` | Tested (M51) | ADR-0067 single-hop BFD + RFC 5882 BGP coupling | Single-peer EBGP topology with BFD enabled on both sides (FRR `bfdd`, fast profile: 300 ms × 3 ≈ 900 ms detection; BGP hold timer 90 s). The non-strict phase asserts BGP Established plus BFD Up from both sides, kills FRR's `bfdd` once, proves rustbgpd's BFD goes Down and tears BGP out of Established far faster than the hold timer, then verifies `watchfrr` recovery. The strict phase restarts rustbgpd with `strict = true` while FRR's BFD peer is shut down, proves local BFD remains Down and BGP is withheld, then sends a fresh FRR peer `shutdown` AdminDown and requires the cause-only Down→Down observation to release BGP while `GetBfdSessions` truthfully stays Down. Its optional `remoteAdministrativeDown` field is the primary oracle: explicitly false before the pulse, true while BGP is permitted, and false again after FRR `no shutdown`; daemon-log matching is not a verdict. BFD must restore Up without BGP churn, cross-checked with authoritative non-stale rustbgpd state/flap/uptime and FRR establishment counters. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd + bfdd) ×2 | 10.7.1 | `tests/interop/m51b-bfd-dynamic-frr.clab.yml` | Tested (M51b) | Single-hop BFD for `[[dynamic_neighbors]]` range sessions + RFC 5882 BGP coupling | rustbgpd has no static neighbor, only a `10.0.0.0/16` range with `bfd = { profile = "fast" }` (300 ms × 3 ≈ 900 ms detection; BGP hold timer 90 s). Two FRR peers on separate links dial in. The driver asserts both accepted sessions reach Established and BFD Up from both sides, with a `bfd_session_up` series per session. It then freezes frr1 with `docker pause`, so its bfdd stops sending while the link stays up, and asserts that rustbgpd logs BFD Down within the detection time, tears the session down with a Cease / BFD Down NOTIFICATION far under the hold timer, and removes that session's BFD session and series, while frr2's BGP and BFD sessions stay up without a flap. Unpausing frr1 lets it dial in again, and the new session's BFD comes Up on both sides. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd + bfdd) | 10.7.1 | `tests/interop/m108-bfd-multihop-frr.clab.yml` | Tested (M108) | RFC 5883 multihop BFD + RFC 5882 BGP coupling across two hops | rustbgpd and its FRR iBGP route-reflector client peer between routed /32 loopbacks through a Linux forwarding node. rustbgpd uses its configured listen address as the UDP/4784 transmit source. The lab asserts BGP Established and BFD Up from both sides with both reporting multihop mode; stops middle-hop forwarding and asserts BFD Down, Cease / BFD Down counter growth, and BGP teardown; then restores forwarding and asserts BFD and BGP recovery on both sides. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| BIRD | 3.4.1 | `tests/interop/m43-tcp-ao-bird.clab.yml` | Tested (M43) | TCP-AO startup, queued-child reconciliation, full live key rotation, and crash-restart recovery | Single-peer EBGP topology. rustbgpd (AS 65001, 10.0.43.1) starts with deprecated SendID/RecvID `1/11` plus preferred `2/12`; BIRD 3.4.1 (AS 65043, 10.0.43.2) uses directionally reversed IDs and preinstalls nonpreferred successor `13/3`. Before either mode starts BIRD, the driver requires the exact image tag and local image ID, the sleeping container command, exact `bird --version`, and successful parse-only validation of all four bound configs. The uninterrupted driver proves the initial exact two-key inventory, SIGHUP-appends rustbgpd successor `3/13`, selects it in generation 3 after peer-use observation, then deletes both deprecated predecessors in generation 4. It requires the exact sole-survivor inventory with Current `3` / RNext `13`, clean authentication counters, an unchanged Established-since token and flap count, the original route present at every sample from a 100 ms polling oracle, and increased authenticated traffic on the survivor. It then restarts BIRD with a mismatched preferred-key secret and requires both a successful RibService withdrawal observation and a live non-Established BIRD protocol row throughout the 40-second fail-closed window. A separate mode SIGKILLs rustbgpd after the add-only generation, while selection/deprecation is `awaiting_peer`, and after deletion. Each crash must make BIRD leave Established; the restart must use the last copied config with a new daemon PID and recover as fresh generation `1/1` / `idle`, the exact intended MKT inventory, mandatory TCP-AO with clean failure counters, the route and session, and the phase-correct Current/RNext pair. The job also runs a deterministic kernel receipt where a child under dynamic owner `127.0.0.0/24` completes before the listener successor flip and is reconciled forward on accept with its logical owner metadata. **Hosted kernel-dataplane CI** includes both M43 modes; the workflow warns and skips its TCP-AO steps on a kernel without `CONFIG_TCP_AO`, and the aggregate rejects an M43 success whose `tcp_ao_supported` output is not true. |
| grpcurl (mTLS client) | n/a | `tests/interop/m44-grpc-tier-authz.clab.yml` | Tested (M44) | ADR-0064 gRPC tier authorization over native mTLS | Single rustbgpd node, no BGP peer — exercises the gRPC authorization boundary, not a routing session. `tests/interop/scripts/gen-m44-certs.sh` builds a CA, a server cert (`DNS:rustbgpd.local`), and four client certs whose `rustbgpd://` URI SANs map to roles via `[security.grpc.roles]` (`observer`, `automation`, `operator`, plus an unmapped `intruder`). The daemon runs `enforcement = "tier"` (the v0.24.0 default) with an mTLS gRPC listener. The driver presents each client cert to `grpcurl` (verifying the server cert against `-servername rustbgpd.local`) and asserts the per-tier contract: observer can `ListReceivedRoutes` but not `AddNeighbor`; automation can `AddNeighbor` but not `TriggerMrtDump`; operator can `TriggerMrtDump`; the unmapped principal is denied `ListReceivedRoutes`; and `bgp_grpc_authz_decisions_total` records positive counts under the `role_tier_denied` / `principal_unmapped` labels. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| gnmic (mTLS client) | 0.50.0 | `tests/interop/m54-gnmi-openconfig.clab.yml` | Tested (M54) | ADR-0070 gNMI / OpenConfig telemetry + Set over native mTLS | Single rustbgpd node, no BGP peer — exercises the collector-facing and operator-facing gNMI surface through the real `gnmic` client. The daemon serves `gnmi.gNMI` only on an mTLS-configured TCP listener; the driver presents the operator client certificate generated by `tests/interop/scripts/gen-m54-certs.sh`, verifies `Capabilities` reports gNMI `0.10.0`, the OpenConfig BGP modules, and `JSON` / `JSON_IETF`, reads the supported OpenConfig BGP global and neighbor `state` paths with `Get`, proves static numbered-neighbor `Set` add/delete plus peer-group and dynamic-neighbor-prefix Set persistence, asserts an undefined dynamic-neighbor peer-group is rejected with `InvalidArgument`, proves commit-confirmed confirm/cancel, asserts read-tier `Set` is denied and unsupported leaves return `Unimplemented`, and proves `Subscribe STREAM/SAMPLE` emits repeated snapshots for `global/state/router-id`. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| gnmic (mTLS client) + FRR (bgpd) | 0.50.0 / 10.7.1 | `tests/interop/m56-gnmi-onchange-frr.clab.yml` | Tested (M56) | ADR-0070 deferral resolved — gNMI `Subscribe ON_CHANGE` (session-state only) | Two-node topology (rustbgpd ↔ FRR) with the default configuration (ON_CHANGE follows the live session-event stream). After the peering reaches Established, the driver first asserts that `STREAM ON_CHANGE` on an unsupported leaf (`state/peer-as`) is rejected with `Unimplemented`. It then runs a short subscribe with no flap to validate the initial-snapshot scope: the captured log must contain exactly one `ESTABLISHED` update for the configured peer before exactly one `sync_response`, with no later updates. A second subscribe opens in the background, the driver `clear bgp` on the FRR side to flap, and the driver asserts a non-ESTABLISHED state appears in the post-flap log (which can only come from the flap transition — the initial snapshot already showed ESTABLISHED). Finally, the driver opens a third subscription and asserts that reconnect yields a fresh initial snapshot (no replay of disconnected-window transitions — gNMI carries no cursor on reconnect). Full re-ESTABLISHED inside the test window is informational because FRR reconverge time is timing-sensitive. Reuses the M54 mTLS PKI for the gNMI listener. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| FRR (bgpd) ×5 + raw-BGP fixture + transparent route server | 10.7.1 | `tests/interop/m55-bgp-roles-otc-frr.clab.yml` | Tested (M55) | ADR-0071 BGP Roles + Only-to-Customer (RFC 9234) | rustbgpd (AS 65001) peers with FRR nodes for the three compatible role pairs (Provider↔Customer, RS↔RS-Client, Peer↔Peer), one incompatible Provider↔Provider session, and one strict-role peer where FRR advertises no Role. The driver checks negotiated roles, OPEN rejection, and OTC=65001 at the FRR Customer. A raw Customer sends an OTC leak and a malformed-length OTC UPDATE that also withdraws a previously accepted route. The driver checks both drops, the withdrawal and the reason counters. On a separate link FRR (AS 65006) sends a tagged route through a transparent server (AS 65008) with no Roles configured. The rustbgpd client rejects the member's OTC with `ingress_rs_mismatch` and accepts an untagged control route from the same server. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| FRR (bgpd) | 10.7.1 | `tests/interop/m45-evpn-type5-injection.clab.yml` | Tested (M45) | EVPN Type 5 (IP Prefix) control-plane injection via gRPC (RFC 9136) | rustbgpd injects an interface-less Type 5 IP-Prefix route through `InjectionService.AddEvpnRoute` (`rbgp evpn add-ip-prefix`) with ESI 0, the L3VNI in the label, and a Router MAC extended community; the driver asserts FRR receives the injected Type 5 with the correct next-hop and Route Target, then deletes it and asserts withdrawal. **Hosted CI** in `.github/workflows/interop.yml` (no kernel features required). |
| FRR (bgpd) | 10.7.1 | `tests/interop/m36-evpn-vtep-smoke.clab.yml` | Tested (M36) | EVPN VXLAN VTEP dataplane (Linux FDB reconciler) real-VTEP smoke — rustbgpd as VTEP, FRR as originator | iBGP/AS65000 single-peer topology. rustbgpd container pre-creates `br100` + `vxlan100` (nolearning, local 10.0.0.1) plus a foreign-static FDB entry (`02:99:99:99:99:99 → 10.0.0.99`); FRR injects MAC `02:aa:bb:cc:dd:01` on its dummy bridge port to trigger Type 2 origination. Test asserts rustbgpd's `bridge fdb show dev vxlan100` produces both required kernel rows (the `master <bridge>` row carrying `extern_learn`, and the `self`/`dst <remote>` row also carrying `extern_learn`), then withdraws and asserts cleanup, and verifies the foreign-static entry survives both cycles (validates ADR-0054 §5/§7 foreign-entry preservation against a real Linux 6.17 kernel). 8/8 PASS locally. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`; the complementary privileged netns test at `crates/evpn-linux/tests/netns_dataplane.rs` (gated on `EVPN_LINUX_NETNS=1`) covers the same FDB programming path under direct cargo control. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m60-evpn-adoption-sweep.clab.yml` | Tested (M60) | ADR-0079 single-dst FDB adoption sweep kill-and-restart — stale-state reaping + still-desired re-adoption against a real kernel | Same iBGP/AS65000 VTEP shape as M36. FRR advertises Type 2 MACs A (`02:aa:bb:cc:dd:01`) and B (`02:aa:bb:cc:dd:02`); rustbgpd programs both as `extern_learn` single-dst rows, the driver plants a foreign-static row (no marker) while the daemon runs, then `kill -9`s the rustbgpd process — the container's netns and its FDB rows survive (crash-leftover premise, asserted). While the daemon is down FRR withdraws B's binding. Restart with `RUSTBGPD_EVPN_ADOPTION_REAP_DEFERRAL_SECS=5` and assert: row A stays present with `extern_learn` continuously across the reap window (adopted + re-claimed, polled at 1 s grain); row B is reaped after the deferral (bounded by the 60 s periodic-dump cadence); both foreign rows survive untouched; Prometheus reports `evpn_fdb_single_dst_adopted_total >= 2` and `evpn_fdb_single_dst_reaped_total == 1` for the restarted process. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m61-evpn-l3-adoption-sweep.clab.yml` | Tested (M61) | ADR-0079 EVPN L3 adoption sweep kill-and-restart — VRF routes, L3 neighbors, and L3VXLAN FDB rows against a real kernel | The L3 companion to M60, over the M48 symmetric Interface-less IRB topology (vrf1 / L3VNI 100, kernel devices via `start-rustbgpd-m39-pe1.sh`). FRR originates Type 5 prefixes A (`198.51.100.0/24`, start-script tenant address) and B (`203.0.113.0/24`, driver-injected on `lo-vrf1`); rustbgpd imports both into vrf1's kernel table as `via 10.0.0.2 dev l3vxlan100 proto bgp ... onlink` rows plus the shared resolution rows — the `PERMANENT` + `extern_learn` L3 neighbor (FRR's VTEP IP → router MAC) and the `extern_learn` + `self` L3VXLAN FDB row (A and B share FRR's single VTEP IP / router MAC, so one neighbor + one FDB row serve both). The driver plants a foreign `proto static` route, a permanent non-`extern_learn` neighbor, (ADR-0082) an `extern_learn` + permanent neighbor stamped `protocol zebra` — foreign by stamp despite carrying the full legacy marker pair — and (ADR-0082 strict flip) an `extern_learn` + permanent neighbor with NO protocol stamp, the exact shape a pre-stamp rustbgpd left behind, which the post-v0.38.0 strict rule must refuse (strict is the only mode) — while the daemon runs, then `kill -9`s the rustbgpd process — the container's netns and every kernel row survive (crash-leftover premise, asserted). While the daemon is down FRR withdraws B. Restart with `RUSTBGPD_EVPN_ADOPTION_REAP_DEFERRAL_SECS=5` and assert: route A and the shared resolution rows stay fully marked through the 1 s poll window that ends when B disappears (adopted + re-claimed), then remain marked at a single recheck 10 s later; route B is absent within the 90 s bound (the deferral value is configured, not asserted as a lower bound; its resolution rows are A's, so they must not be reaped — the route-before-resolution reap order is pinned by the reconcile unit tests, not observable here); all four foreign rows survive untouched (the stamp-less one still stampless — the pre-flip stamp-or-legacy rule would have adopted and reaped it) and the re-claimed neighbor row shows the ADR-0082 `NDA_PROTOCOL` ownership stamp (`proto bgp` in `ip neigh show`); Prometheus reports `evpn_l3_route_adopted_total == 2`, `evpn_l3_route_reaped_total == 1`, and neighbor/FDB adopted `== 1` / reaped `== 0` for the restarted process. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m62-blackhole-adoption-sweep.clab.yml` | Tested (M62) | Durable BLACKHOLE receipt kill-and-restart — exact adoption, stale reap, and foreign marker preservation | Over M41's EBGP shape, A+B install and appear exactly in mode-0600 `blackhole-owned.json` before SIGKILL. The driver also plants foreign `proto static` and unreceipted `proto bgp` BLACKHOLE rows. After B is withdrawn while down, restart adopts only receipted A+B: A stays continuous and is reclaimed, B remains pending through the deferral then reaps, both foreign rows survive with no status, counters are exactly two adoptions/one reap, and the final receipt is exactly A. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| GoBGP ×2 (PE1 + PE2) | 4.13.0 | `tests/interop/m65-evpn-single-active-failover.clab.yml` | Tested (M65) | ADR-0083 single-active failover blackout measurement — pre-installed backup path, one-message swap, ordered teardown against a real kernel | rustbgpd is the remote VTEP (receive side, the device under test); two GoBGP-driven PEs over plain kernel bridge/VXLAN dataplanes share single-active ES `00:00:00:00:00:00:00:00:00:01` for VNI 100, and a host behind the DUT pings the dual-homed CE (a bridge over both attachment circuits) at a 100 ms grain. GoBGP — not a second rustbgpd or FRR — because the failure injection must be the RFC 7432 §8.2 mass-withdraw wire shape (EAD-per-ES withdrawn while the MAC routes stay advertised): rustbgpd can originate the Single-Active flag but has no AC binding, and its SIGHUP ES-removal drains + synchronously re-keys the VNI's Type 2 routes, destroying the swap window; FRR's EVPN multihoming is all-active only. The driver injects EAD-per-ES (Single-Active ESI Label flag) + EAD-per-EVI from both PEs and the CE MAC's ESI-attached Type 2 from pe1, asserts the slice-2 pre-install (`NDA_NH_ID` row behind a one-member group, member = pe1's per-VTEP NH, pe2's NH pre-created as standby but NOT a member), then downs pe1's CE leg and withdraws only its EAD-per-ES. Hard asserts: the same group id is retargeted to the pre-created backup NH in one membership replace (new member id == the pre-install standby id — the swap allocates nothing), the MAC row's nhid is held continuously (never flushed), the withdrawn PE's NH is GC'd, `evpn_single_active_backup_swaps_total == 1` / gauge `== 1`, traffic flows again via pe2; then pe2's EAD-per-ES withdrawal (eligible set empty, pe1's MAC route still advertised) drives the ordered teardown — rows flushed, group + NHs gone, `evpn_single_active_teardowns_total == 1`, gauge back to 0, pings hard-dead (no Type 3 routes are ever injected, so no flood entries exist anywhere: known-unicast via the NHG row is the only fabric path and the swap is the only restoration mechanism). Foreign FDB rows (pre-loaded + driver-planted) and a driver-planted untagged fdb nexthop survive untouched. The blackout window is measured from the ping stream (max consecutive missed-probe run); the hard bound is < 3 s, separating the debounced RIB-event recompute from a regression to the periodic poll backstop. The driver fails if the prober log has fewer than two replies. Node failure (hard PE kill) is scoped out by construction: the dead PE's session carries its MAC routes down with its EAD-per-ES, so no swap window exists — that path is detection-bounded flush + relearn (M36/M60 semantics). **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| rustbgpd ×3 (VTEP/RR + PE1 + PE2) | in-tree HEAD | `tests/interop/m66-evpn-es-drain-handover.clab.yml` | Tested (M66) | ADR-0084 Ethernet Segment drain service handover — rustbgpd on both sides (origination PEs + receive-side VTEP) against a real kernel | The proof M65 couldn't be: M65 needed GoBGP PEs because rustbgpd had no deliberate origination-side withdrawal stimulus; the ADR-0084 runtime drain (`rbgp evpn es drain <esi>`) is that stimulus now, so all three BGP speakers are rustbgpd — two full-dataplane single-active segment PEs (ES `00:00:00:00:00:00:00:00:00:01`, VNI 100, RFC 9785 highest-preference DF: pe1 200 > pe2 100) and the M65-shape remote VTEP doubling as iBGP RR so the PEs see each other's Type 4 routes. A host behind the VTEP pings the dual-homed CE at a 100 ms grain across the cycle. Unlike M65, the flood path is present (Type 3 IMET asserted from both PEs; each daemon programs its `extern_learn` all-zero VXLAN flood rows from the IMET routes it receives, with no static flood rows in the topology) so the surviving PE's MAC-learning gap is bridged after the drain. Hard asserts: steady state carries Type 4 + EAD-per-ES + EAD-per-EVI from both PEs and the CE MAC's ESI-attached Type 2 from the DF only, behind the ADR-0083 one-member NHG with the backup NH pre-created; the drain RPC is operator_only (observer principal over a UDS listener → PermissionDenied, unknown ESI → NotFound — rbgp against tier-enforced bearer-token/UDS listeners); draining pe1 reports `drained=true changed=true member_vni_count=1` (repeat → `changed=false`), withdraws all four route classes from the VTEP while pe2's stay intact, drops pe1's `evpn_df_role` df gauge to 0 and promotes pe2 to DF; the service hands over — pe2 learns the CE MAC through the now-open flood path, originates its own Type 2, and the VTEP's CE MAC FDB row re-resolves toward pe2's VTEP IP; a SIGHUP reload WHILE DRAINED that keeps the ES configured (made non-trivial by live-adding a bridge-less L2VNI, forcing a real EVPN runtime apply) does not resurrect the routes (ADR-0084 decision 3); undrain restores Type 4 + both EAD classes immediately and pe1 re-wins DF (revertive preference); after one CE maintenance-exit ARP broadcast the CE-MAC Type 2 from pe1 and end-to-end service are asserted back — the broadcast is required because this lab's Ethernet Segment has no `interface` binding, so same-ESI local bias does not apply and the peer's Type 2 replaces the drained PE's local AC row; the daemon sees that port move and drops its local claim, so pe1 originates the CE MAC again only after its kernel relearns it. The receive-side backup-swap counter may fire transiently during the drain (ordering-dependent) — logged, never asserted. Blackout measured informationally with one generous < 30 s bound; the BUM-flood-only enforcement of an unbound segment (a drained/non-DF AC does not block known unicast; M67 covers the whole-port block of a bound segment) typically keeps the observed gap near zero while the control-plane handover completes behind it. The pre-loaded foreign FDB row survives untouched, and the VTEP ends with two daemon-owned flood rows toward the PEs. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| rustbgpd ×3 (VTEP/RR + PE1 + PE2) | in-tree HEAD | `tests/interop/m67-evpn-link-drain-failover.clab.yml` | Tested (M67) | ADR-0085 link-driven Ethernet Segment drain failover and held-off recovery — a real AC failure, not an RPC, drives the drain end-to-end | The M66 sibling with the production trigger (ADR-0085 decisions 1–3, the close of the origination-side withdrawal-stimulus arc: RPC drain proven by M66, link-driven drain here). Same five-node topology — two full-dataplane rustbgpd single-active segment PEs (RFC 9785 highest-preference DF: pe1 200 > pe2 100) behind a rustbgpd VTEP/RR, a host pinging the dual-homed CE at a 100 ms grain — but the PEs bind their CE-facing attachment circuit (`interface = "eth2"`, `recovery_delay_seconds = 5`). The failure injection is `ip link set eth2 down` INSIDE pe1: the binding watches pe1's own ifindex carrier (`IFF_LOWER_UP`), and on a containerlab veth pair the CE leg drops carrier too — cable-pull semantics, admin-down and cable pull deliberately the same signal. Hard asserts: pe1's carrier monitor demonstrably armed (log line) and the pe1 link/operator and pe2 link `evpn_es_drained` gauges 0 before the failure; on AC loss the `link` reason gauge goes 1 with NO operator involvement (operator gauge stays 0, coordinator log line present), pe1's df gauge drops, all four route classes (Type 4 + EAD-per-ES + EAD-per-EVI + Type 2) withdraw from the VTEP — the RFC 7432 §8.2 mass-withdraw shape — while pe2's survive, pe2 promotes to DF, and the VTEP's CE-MAC FDB row re-resolves toward exactly pe2; on `ip link set eth2 up` the gauge must still read 1 on every sub-second sample through up+3 s (the recovery hold-off, RFC 8584 §3 damping — the one strict-ish timing assert, framed as "still held at t+3 s" against the 5 s window) before releasing (~5.5 s observed), then pe1's routes return and pe1 re-wins DF revertively; a down-up-down-up flap inside the hold-off keeps the gauge at 1 past the FIRST up's would-be deadline (proving the re-arm cancelled it) with routes still withdrawn, and recovery completes only after the LAST up + hold-off; operator/link reason composition (decision 2): an operator drain plus a full link down/up cycle leaves the ES withdrawn (the operator reason survives link recovery), and only the operator undrain restores origination. Blackout measured informationally (100–300 ms local — unlike M66's RPC drain the AC is really dead, so this is the genuine failover) with a generous < 30 s bound; the recovered DF's Type 2 returns after the M66-established CE maintenance-exit broadcast. Foreign FDB state survives; fresh runs always assert both baseline pins, regardless of drain metric presence. Manual reuse of an existing topology requires `M67_RERUN=1`, which makes the two fresh-bring-up-only pins informational because a prior cycle can leave both PEs advertising the CE MAC. The opt-in is rejected in CI; only `0` and `1` are accepted. Since the single-active whole-port AC gate landed (the bound AC is the port handle), the script also asserts the RFC 7432 non-DF full-AC blocking transitions: pe2's bound AC bridge port reads `state disabled` at steady state (NonDF), opens to `state forwarding` on DF promotion (a prerequisite for the flood-path relearn), and re-blocks after the revertive failback. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m37-evpn-local-origination.clab.yml` | Tested (M37) | EVPN local MAC origination (Type-2 + Type-3 IMET) smoke — rustbgpd as VTEP originator, FRR as consumer | Inverts M36's roles to validate the upward EVPN flow added with EVPN local MAC origination. iBGP/AS65000 single-peer topology. rustbgpd container pre-creates `br100` + `vxlan100` + a non-VXLAN bridge port (`veth100a` enslaved to `br100`); the daemon subscribes to `RTNLGRP_NEIGH` (enum group id `3`, **not** the legacy bitmask `RTMGRP_NEIGH = 4`) on the rtnetlink socket and runs the `notify::classify_neigh` classifier on every `RTM_NEWNEIGH AF_BRIDGE` message. Test asserts (1) FRR sees exactly one Type 3 IMET NLRI key `[3]:[0]:[32]:[10.0.0.1]` originated by rustbgpd at startup; (2) `bridge fdb add 02:aa:bb:cc:dd:01 dev veth100a master static` triggers a Type 2 route visible on FRR within ~15s whose next-hop line carries 10.0.0.1; (3) `bridge fdb del` triggers the Type 2 withdraw within ~15s; (4) `docker stop` on rustbgpd causes the Type 3 IMET to drain. The driver does not decode PMSI attributes, RFC 8365 labels, or ORIGINATOR_ID. 4/4 PASS locally against Linux 6.17 + FRR 10.7.1. Validates ADR-0055 §1-§6 end-to-end. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m37-evpn-mac-ip-origination.clab.yml` | Tested (M37+IP) | EVPN MAC-with-IP Type-2 origination smoke — FRR-style replace model | iBGP/AS65000 single-peer topology. Same rustbgpd-as-VTEP / FRR-as-consumer shape as M37 but exercises the upward flow extended by MAC-with-IP origination: `bridge fdb add MAC` originates a MAC-only Type 2; `ip neigh add IP lladdr MAC dev br100 nud reachable` causes the daemon to withdraw the MAC-only and emit a MAC+IP Type 2 (replace invariant — never both at once). Withdrawing the neighbour pulls the MAC+IP and the MAC-only path re-originates. Operator prerequisite: `neigh_suppress on` on every VXLAN port so the kernel routes ARP/ND bindings into the bridge's neighbour table. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| rustbgpd ×2 (PE1 + PE2) | in-tree HEAD | `tests/interop/m38-evpn-df-election.clab.yml` | Tested (M38) | EVPN multi-homing (ESI, Type-1/Type-4) observable DF election + Type 1/4 origination | Two rustbgpd PEs share an ESI on a non-zero `[[ethernet_segments]]` entry; each originates Type 4 ES and Type 1 EAD routes per RFC 7432 §8.5, with default-modulo election configured and RFC 8584 HRW available in the control-plane state machine. Asserts (1) PE1 reports DF=1 and PE2 reports DF=0 for `(esi, vni)` within the 60 s poll via `evpn_df_role`; (2) after PE1 shuts down, PE2 promotes to DF within 120 s and `evpn_df_role_changes_total{esi,vni}` increments; (3) a Type 4 ES route in each PE Loc-Rib carries the ES-Import RT extcomm (RFC 7432 §7.6) and a Type 1 route carries the ESI Label extcomm (RFC 7432 §7.5). The driver does not separately assert EAD-per-EVI origination or which DF algorithm carved the split. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`; the EVPN BUM-flood-suppression kernel primitive validation continues to live on the parallel Docker harness gated in `ci.yml`. The former M46 (HRW) and M49 (preference-DF) smokes — rustbgpd ×2 on this same two-PE shape — are retired: the DF-promotion-after-peer-loss property they asserted lives here, their non-modulo election premises are pinned by the `hrw_m46_interop_premise_pins_winner` / RFC 8584 known-answer and `ext_comm_df_election_preference_bytes_decode_for_rfc9785_algorithms` / `ext_comm_df_election_hrw_roundtrips_reserved_bytes_zero` unit tests, and M69 keeps preference-DF proven cross-vendor. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m39-evpn-type5-symmetric-irb.clab.yml` | Tested (M39) | EVPN symmetric IRB (Type-5 / L3VNI) bidirectional, Interface-less (RFC 9136 §4.4.1) | Two-VTEP topology with rustbgpd PE1 (10.0.0.1, AS 65000) directly peered to FRR PE2 (10.0.0.2, AS 65000) — no Route Reflector. PE1 runs vrf1/L3VNI 100 with the L3VXLAN device enslaved directly to the VRF (Interface-less, per ADR-0058 §3); FRR PE2 uses its bridge/SVI shape. PE1 tenant `192.0.2.0/24` (host 192.0.2.1/24) lives on `lo-vrf1`; PE2 tenant `198.51.100.0/24` (host 198.51.100.1) is originated by FRR. Asserts: (1) BGP Established (90 s poll); (2) FRR sees PE1's Type 5; (3) rustbgpd sees PE2's Type 5; (4) PE1 kernel route for 198.51.100.0/24 via 10.0.0.2 dev l3vxlan100 in table 100 with `proto bgp` and `onlink`; (5) PE1 neighbor row for 10.0.0.2 has an lladdr and one of PERMANENT/extern_learn/offload; (6) PE1 FDB row for dst 10.0.0.2 carries self; (7) gRPC `IpVrfState.installed_routes_count == 1`; (8) bidirectional ping over the L3VNI VXLAN tunnel via `ip vrf exec vrf1 ping`; (9) withdrawal of PE1's tenant route makes FRR drop the Type 5. Operator-supplied Router MAC on the rustbgpd side (`router_mac = "02:00:00:00:01:01"` in PE1 TOML) — the startup script writes the value onto the L3VXLAN device so the IP-VRF readiness probe passes. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`, which loads the required `vrf` module and skips the test when the runner kernel has none. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m39b-evpn-auto-rt-frr.clab.yml` | Tested (M39b) | EVPN auto-derived Route Targets, cross-vendor (RFC 8365 §5.1.2.1 / `AS:VNI`) | Two-node rustbgpd↔FRR L3VNI topology with `auto_derive_route_target = true`. Proves bidirectional Type 5 import via auto-derived RT, validating that rustbgpd's L3VNI auto-RT uses the plain `AS:VNI` form FRR's tenant-VRF auto-RT expects (FRR's `autort rfc8365-compatible` is MAC-VRF/L2VNI-only, so the RFC 8365 opaque form does not import cross-vendor for L3VNIs). **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m109-evpn-ipv6-underlay-vtep.clab.yml` | Tested (M109) | EVPN L2 over an IPv6-only VXLAN underlay — IPv6 VTEP addresses, IPv6 BGP transport, 16-octet EVPN next hops | The first topology in this suite to run the VXLAN underlay on IPv6. iBGP/AS65000 single-peer over IPv6 transport (`fd00:109::1` ↔ `fd00:109::2`), VNI 109, both VXLAN ports `nolearning` with their IPv6 underlay address as `local`. The `eth1` link carries no IPv4 address on either side and the driver asserts that first, so no IPv4 path exists that could satisfy a later assertion; it also asserts both devices report `local <IPv6>` (rendered from `IFLA_VXLAN_LOCAL6`). Asserts next-hop *values*, not route presence: Type 3 IMET in both directions and Type 2 MAC-only plus MAC+IP in both directions, each carrying the originator's IPv6 VTEP address — `fd00:109::1 ipv6` read off FRR's per-path `nexthops` for routes rustbgpd sent, and `nextHop` from gRPC `ListBestEvpnRoutes` for routes FRR sent. rustbgpd's L2VPN/EVPN MP_REACH codec accepts and emits a next-hop length of 4 or 16 and nothing else, so an IPv6 value is only reachable through the 16-octet encoding. Kernel programming toward an IPv6 remote VTEP is asserted as both required rows — a `master br109` row with `extern_learn` or `offload`, and `<MAC> dst fd00:109::2 self` with `extern_learn` or `offload` — then withdrawn and asserted absent in a successful dump that still holds both planted foreign static rows, one of them a `self` row with an IPv6 `dst`; that same-dump guard keeps the withdraw assertion from passing on an empty or failed dump. Tenant addresses are IPv6 (`2001:db8:109::9` / `::19`), so the Type 2 IP field exercises the `[128]` length marker. 17/17 PASS on two consecutive fresh deploys against Linux 7.0 (`7.0.0-30-generic`) + FRR 10.7.1. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m110-evpn-ipv6-underlay-irb.clab.yml` | Tested (M110) | EVPN symmetric Interface-less IRB (Type 5 / L3VNI, RFC 9136 §4.4.1) over an IPv6-only VXLAN underlay | The L3 companion to M109, and the M39 shape one address family over: rustbgpd PE1 (`fd00:110::1`) directly peered to FRR PE2 (`fd00:110::2`) in AS 65000 over IPv6 transport, both running vrf1 / L3VNI 110 with the L3VXLAN device enslaved straight to the VRF. Tenant prefixes are IPv6 by necessity: the Interface-less install path does not implement `RTA_VIA`, so prefix, gateway, and next-hop families must agree and an IPv4 tenant prefix under an IPv6 VTEP is refused at origination and dropped at import (see [`reference/limitations.md`](reference/limitations.md)). PE1 originates `2001:db8:110:1::/64` from its kernel table and PE2 originates `2001:db8:110:2::/64` via `advertise ipv6 unicast`. Asserts the underlay carries no IPv4, both L3VXLAN devices report an IPv6 `local`, Type 5 in both directions with the originator's IPv6 VTEP as next hop, PE1's kernel route `2001:db8:110:2::/64 via fd00:110::2 dev l3vxlan110 proto bgp … onlink` in table 110, the `PERMANENT` + `extern_learn` L3 neighbor resolving `fd00:110::2` to PE2's router MAC, a `dst fd00:110::2 self` L3VXLAN FDB row (trailing flags not pinned), gRPC `IpVrfState.installed_routes_count == 1`, bidirectional tenant ping across the L3VNI, and both withdraw directions clearing the far side. **2026-09-08 correction:** the [fresh broken-state capture](artifacts/interop/m110-frr-ipv6-l3vni-next-hop-20260908T194637Z/README.md) found VNI 110 Up and the correct IPv6 originator IP alongside default `Advertise-pip: Yes`, IPv4 system IP `10.110.0.2`, and differing system/router MACs. FRR's PIP next-hop selection explains the advertised `a6e:2::`; this refines the [earlier startup explanation](artifacts/interop/m110-frr-ipv6-l3vni-next-hop-20260905T114909Z/README.md), whose capture remains historical evidence. This standalone, non-anycast lab now explicitly uses `no advertise-pip`, selecting its IPv6 VTEP and router MAC. [Three fresh candidate deployments passed all 19 unchanged assertions](artifacts/interop/m110-ipv6-underlay-no-pip-20260908T195135Z/README.md), with unchanged startup ordering and a retained 13-pass/6-fail baseline as the actual wrong-next-hop negative control. The hosted `kernel-dataplane` job uses one fresh deployment without retry when VRF support is available. [Main qualification](https://github.com/lance0/rustbgpd/actions/runs/34284445240/job/102259125380) passed all 19 unchanged assertions at `b6ce8d6f155ea404c338d0eb94329b2ec132e65a`. This is a scoped peer-configuration workaround, not an upstream FRR fix or an IPv6 PIP support claim. This leg is single-homed; a multi-homed IPv6 underlay is untested here. Requires the `vrf` and `vxlan` kernel modules. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m117-evpn-l2-flood-ping-frr.clab.yml` | Tested (M117) | EVPN L2 BUM flooding over ingress replication — an ARP-driven ping across VXLAN through the flood row rustbgpd programs from FRR's Type 3 IMET | iBGP/AS65000 single-peer topology, VNI 117, one host behind each VTEP, with bridge learning off on both VXLAN ports, no static zero-MAC flood row on rustbgpd's `vxlan117`, and no permanent neighbor entries on the hosts. The driver asserts that premise, then that rustbgpd programs exactly one zero-MAC row (`dst 10.0.117.2` carrying `extern_learn`; none toward its own VTEP) and that FRR has a zero-MAC flood row toward rustbgpd's VTEP. With both ARP caches flushed, h1 pings h2 and h1's entry for h2 must be ARP-learned, so the broadcast ARP request crossed the tunnel through the daemon's row. FRR then withdraws its IMET (`no advertise-all-vni`): the row is removed; on re-advertisement it returns and the ping passes again. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m121-evpn-all-active-frr.clab.yml` | Tested (M121) | EVPN all-active forwarding with a Linux LACP CE: RFC 9785 Highest-Preference DF cells, the default-modulo hazard, and the ADR-0140 core-isolation hold | rustbgpd and FRR share one all-active Ethernet Segment toward a CE bonded with 802.3ad, checked against the CE's kernel LACP state. Four cells, each with fresh namespaces and durable state: FRR as DF, rustbgpd as DF (preference 300), the default-modulo fallback with no preference configured, and core isolation. The DF cells check known-unicast delivery in both directions and BUM forwarding by the expected DF with exact per-packet identities; the FRR-DF cell also cycles carrier. The core-isolation cell cuts rustbgpd's underlay, checks where the CE's flows go during the cut and the recovery hold, and restarts the daemon before End-of-RIB. Stock FRR 10.7.1 on Linux does not filter BUM as non-DF, so with rustbgpd as DF the CE receives two copies of each BUM frame; the leg pins that copy as a non-enforcement witness ([receipt](artifacts/interop/evpn-all-active-frr-20261012T131652Z/README.md)). Functional packet and protocol-state correctness otherwise; no scale or performance claim. The core-isolation transition loss is measured separately on a quiet host ([loss receipt](perf/evpn-core-isolation-loss-2026-10-20.md)). **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m40-evpn-aliasing-ecmp-frr.clab.yml` | Tested (M40) | ADR-0059 EVPN aliasing dataplane ECMP via FDB nexthop groups against FRR EVPN-MH | Three-node topology with rustbgpd as VTEP observer (10.0.0.1, AS 65000) directly peered to two FRR VTEPs (pe-a at 10.0.0.2 and pe-c at 10.0.1.2) that share ES1 via the bond shape FRR EVPN-MH requires (`es-id 1`, `es-sys-mac aa:bb:cc:dd:ee:ff`; FRR EVPN-MH only registers a local ES when the carrier is a bond device — `start-frr-vtep-mh.sh` builds a `bond` + dummy-slave + bridge attachment per RFC 7432 §5 ESI Type 3 derivation). Asserts: (1) both FRR peers Established to rustbgpd; (2) both FRR nodes show local ES1 in `show evpn es` with the `L` flag; (3) injecting test MAC `02:aa:bb:cc:dd:40` on pe-a's `esdummy` bond leads rustbgpd to program the dataplane entry (the driver does not inspect the BGP Type 2/ESI attributes); (4) rustbgpd's bridge FDB shows a row with decimal `nhid N`; (5) `ip nexthop show` shows the matching group `id N group X/Y ... fdb` whose two members resolve to pe-a's and pe-c's VTEP IPs under the `NHG_TAG | n` / `VTEP_NH_TAG | n` tag scheme; (6) `docker stop pe-c` collapses the entry to single-dst (the projection invariant `empty alias_vtep_ips ⇔ alias_group_key.is_none()` forces N=2 → N=1 to fall back); (7) `bridge fdb del` removes the row and any stale FDB nexthops. 16/16 PASS first-shot against Linux 6.17 + FRR 10.7.1. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m47-evpn-tenant-teardown.clab.yml` | Tested (M47) | ADR-0063 / #210 runtime EVPN tenant teardown via `EvpnService.ApplyEvpnRuntime` | First interop smoke to drive `ApplyEvpnRuntime`. rustbgpd boots a tenant — L2VNI 100 plus Ethernet Segment `00:00:00:00:00:00:00:00:00:01` over member VNI 100 — and advertises its Type 3 (IMET), Type 1 (EAD) and Type 4 (ES) routes to a directly-peered FRR receiver (no Route Reflector). Pure control-plane: no kernel bridge / VXLAN / VRF, so the tenant routes (all under RD 65000:100) live in FRR's global `show bgp l2vpn evpn`. Asserts: (1) BGP Established; (2) FRR receives RD 65000:100; (3) rustbgpd's `ListBestEvpnRoutes` shows the local Type 3 + Type 4; (4) `grpcurl … EvpnService/ApplyEvpnRuntime` with a candidate that drops the whole tenant returns `EVPN_RUNTIME_APPLY_COMMITTED` with L2VNI 100 in the deleted plan (the daemon converges the L2VNI + ES delete through the atomic tenant-teardown path); (5) FRR withdraws RD 65000:100; (6) rustbgpd's `ListBestEvpnRoutes` no longer shows the tenant's Type 3 / Type 4. The linked-IP-VRF + kernel-L3 teardown datapath is covered by **M48**. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m48-evpn-tenant-teardown-datapath.clab.yml` | Tested (M48) | ADR-0063 / #210 runtime EVPN tenant teardown over the kernel L3 datapath | The datapath companion to M47: drives `ApplyEvpnRuntime` to drop a *linked* IP-VRF together with its L2VNI in one pass, proving the Type 5 withdraw + kernel L3 drain that M47 (control-plane) cannot reach. Builds on the M39 symmetric Interface-less IRB datapath — PE1 boots vrf1 / L3VNI 100 (kernel devices via `start-rustbgpd-m39-pe1.sh`) plus a bridge-less L2VNI 10 linked to vrf1. Asserts the tenant comes up (FRR sees PE1's Type 5 192.0.2.0/24 + Type 3 IMET under RD 65000:10; PE1 imports FRR's Type 5 198.51.100.0/24 into vrf1's kernel table), then `grpcurl … EvpnService/ApplyEvpnRuntime` with a candidate that drops the whole tenant returns `EVPN_RUNTIME_APPLY_COMMITTED` with L2VNI 10 + IP-VRF vrf1 in the deleted plan (converged through the atomic tenant-teardown path because vrf1 is referenced by L2VNI 10), and finally that FRR withdraws PE1's Type 5 + IMET and PE1's imported kernel L3 route drains from the vrf1 table. Requires the `vrf`/`vxlan` kernel modules. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m69-evpn-preference-df-frr.clab.yml` | Tested (M69) | RFC 9785 Highest-Preference DF election, cross-vendor | Two-node rustbgpd↔FRR Ethernet Segment for VNI 200. rustbgpd advertises Highest-Preference with `df_preference = 100`; FRR advertises `evpn mh es-df-pref 200` on its bond-backed ES. Default service carving would elect rustbgpd (`200 mod 2` = slot 0 -> lower IP), so asserting rustbgpd NonDF and FRR DF proves the preference-DF wire signal drives the cross-vendor election rather than modulo. Asserts: (1) both peers exchange Type 4 ES routes; (2) rustbgpd's ListBestEvpnRoutes exposes FRR's DF Election extended community as Highest-Preference / preference 200; (3) rustbgpd reports `evpn_df_role{role="nondf"} 1` and DF=0; (4) FRR `show evpn es detail` reports local DF with preference 200 and the remote rustbgpd candidate at preference 100. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| Nokia SR Linux | 26.7.2 | `tests/interop/m123-evpn-dont-preempt-srlinux.clab.yml` | [Tested (M123; 2026-10-13 receipt on 25.10.1)](artifacts/interop/m123-evpn-dont-preempt-20261013/README.md) | RFC 9785 Don't-Preempt (DP) recovery, cross-vendor | rustbgpd and SR Linux share one all-active ES with Highest-Preference and DP on both; a Linux CE bonds both PE links into one LACP aggregator (both PEs present the same LACP system and key). rustbgpd's administrative preference is 200 and SR Linux's 100. Asserts, from rbgp `evpn es list`, ListBestEvpnRoutes and SR Linux ES and BGP RIB state: (1) a booting and then a restarted rustbgpd advertises (100, DP=0) while reporting (200, DP=1) administratively, and SR Linux stays DF with an unchanged role-change stamp; (2) with DP off on both, the restart preempts; (3) when SR Linux loses its CE link, rustbgpd restores (200, DP=1) and becomes DF; (4) SR Linux, raised to 300 and recovering from the link failure, reports `oper-preference-value` 200 / `oper-do-not-prempt` false and rustbgpd stays DF; (5) draining rustbgpd restores SR Linux's (300, DP=1), and the undrained, lower-preference rustbgpd keeps (200, DP=1). Each side's view of the other's DF Election extended community is its own decode. Not covered: SR Linux node restart (the container exits and its containerlab links are lost), Lowest-Preference, more than two PEs, forwarding. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m70-evpn-vlan-aware-bridge-frr.clab.yml` | Tested (M70) | ADR-0089 VLAN-aware bridge FDB attribution, cross-vendor | Two-node rustbgpd↔FRR topology for ADR-0089's v1 Linux shape. rustbgpd owns one `vlan_filtering=1` bridge (`brvlan`) with explicit `bridge_vlan` bindings: VLAN10/VNI100 and VLAN20/VNI200, each backed by a traditional non-external VXLAN device. FRR deliberately stays on the proven traditional side, one bridge/VXLAN per VNI, and originates the same MAC in VNI100 and VNI200. Asserts: (1) BGP Established; (2) FRR discovers and originates Type 3 IMET for both VNIs; (3) FRR advertises the same MAC with RT 65000:100 and RT 65000:200; (4) rustbgpd programs `NDA_VLAN`-scoped remote FDB rows on `vxlan100 vlan 10 dst 10.0.0.2` and `vxlan200 vlan 20 dst 10.0.0.2`; (5) withdrawing the VNI100 MAC removes only the VLAN10 row while the VLAN20 row survives, then the VNI200 withdraw removes the remaining row. This is VNI-per-broadcast-domain service with Ethernet Tag ID 0; SVD / collect-metadata VXLAN, managed netdev creation, and RFC VLAN-Aware Bundle service are outside this lab's scope. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| FRR (bgpd) | 10.7.1 | `tests/interop/m68-evpn-type5-gwip-overlay-index-frr.clab.yml` | Tested (M68) | ADR-0087 native GW-IP overlay-index Type 5 origination — FRR consume-side recursive resolution | Two-node rustbgpd→FRR topology with L3VNI 100 / vrf1 and linked L2VNI 10 on both PEs. rustbgpd runs `overlay_index_mode = "gateway_ip"` and originates a Type 5 for `203.0.113.0/24` from a static VRF route via Gateway Address `10.1.1.5`; FRR has `enable-resolve-overlay-index`. The driver first adds the static route before any companion Type 2 exists and asserts FRR receives the Type 5 but keeps it out of vrf1, using target-scoped FRR/kernel route JSON checks so the unresolved proof cannot be satisfied by an unrelated route. It then originates the gateway MAC/IP Type 2 on L2VNI 10 and asserts FRR imports `203.0.113.0/24` into vrf1 via `10.1.1.5` (BGP RIB and kernel route), proving cross-vendor recursive overlay-index resolution. Finally it withdraws the static route and asserts FRR drops both the Type 5 and the imported VRF route. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| GoBGP | 4.13.0 | `tests/interop/m71-evpn-esi-overlay-type5-receive-gobgp.clab.yml` | Tested (M71) | RFC 9136 §4.3 ESI overlay-index Type 5 refusal — rustbgpd receive-side | Two-node GoBGP→rustbgpd topology; rustbgpd is the receive-side DUT with a full L3 datapath (vrf1 / L3VNI 100 + linked L2VNI 10), GoBGP is the route source. GoBGP injects an ESI overlay-index Type 5 for `203.0.113.0/24` (non-zero ESI `00:..:01`, Router-MAC extcomm, Gateway Address `0.0.0.0`, RT 65000:100) plus the Type 1 EAD-per-ES / EAD-per-EVI rows of the segment. In every phase the route stays in the BGP table, has no kernel route, neighbor or FDB row, and counts once in `evpn_ip_vrf_remote_prefix_drops{vrf="vrf1",reason="unsupported_esi_overlay_index"}`. Phases: (1) the Type 5 alone; (2) with a single-active EAD-per-ES + EAD-per-EVI, while an ordinary Type 5 for another prefix is installed; (3) with an all-active EAD-per-ES; (4) an ordinary Type 5 for the same prefix is installed; (5) withdrawing both leaves vrf1 and the metric clean. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| GoBGP ×2 (PE1 + PE2) | 4.13.0 | `tests/interop/m72-evpn-esi-overlay-type5-all-active-gobgp.clab.yml` | Tested (M72) | RFC 9136 §4.3 ESI overlay-index Type 5 refusal, all-active segment — rustbgpd receive-side | Three-node GoBGP×2→rustbgpd topology; rustbgpd is the receive-side DUT with vrf1 / L3VNI 100 + linked L2VNI 10, pe1 injects the ESI overlay-index Type 5 for `203.0.113.0/24`, and pe1 + pe2 inject all-active EAD-per-ES / EAD-per-EVI rows with distinct RDs. In every phase the route stays in the BGP table, has no kernel route, neighbor, FDB row or nexthop object, and counts once as `unsupported_esi_overlay_index`. Phases: (1) the Type 5 alone; (2) with the EAD rows of both PEs, while one ordinary Type 5 per PE is installed; (3) with the EAD rows of pe1 only; (4) withdrawing the Type 5 clears the metric and leaves the ordinary route of pe1 installed. **Hosted kernel-dataplane CI** via `.github/workflows/kernel-dataplane.yml`. |
| Junos vMX | — | — | Stretch | Lab only, not CI | — | — |
| Arista cEOS | — | — | Stretch | Lab only, not CI | — | — |
| Cisco IOS-XE | — | — | Stretch | If available | — | — |

---

The M61 adoption receipt also pins the component-level ownership counters:
`evpn_l3_neighbor_adopted_total` and `evpn_l3_neighbor_reaped_total` cover the
shared L3 neighbor, while `evpn_l3vxlan_fdb_adopted_total` and
`evpn_l3vxlan_fdb_reaped_total` cover its L3VXLAN FDB resolution row. These raw
counters distinguish restart adoption from deferred cleanup; current route and
IP-VRF state remain the primary operational view.

M122 retains `capture.pcap`, its final payload TSV including TCP ports, capture
diagnostics, the container exit state, and all five daemon logs in `m122-raw-evidence` on success and
failure. Source logs include both sides of the planned restart. The job builds
GoBGP 4.13.0 from pinned source with a lab-only connection trace patch; these
are instrumented binaries, not official release artifacts. Provenance records
the source commit, patch hash, image identity and actual binary hashes.

The collision oracle joins each Cease/7 to its TCP stream and the closing
connection's FSM trace. Rust logs record the actor state before collision
teardown; the GoBGP trace follows the target `net.Conn`, even when its owning
FSM is using another connection. A crossing KEEPALIVE is accepted only when
the trace positively shows that this connection had not consumed its peer's
KEEPALIVE. Missing, truncated, contradictory or ambiguous connection evidence
fails, as does any collision-closed stream carrying an UPDATE. Packet order
and ACKs do not establish application receive state. Normalized traces and
collision witnesses accompany the raw evidence; the final verdict runs after
capture flush and log collection, and the job does not retry.

## Running Interop Tests

### BGP neighbors in a Linux VRF

Run `BIN_DIR=target/debug bash tests/interop/scripts/lab-vrf-neighbors.sh` with
local `rustbgpd` and `rbgp` binaries, Python 3, Docker and Linux VRF support.
The lab uses three private bridges. FRR in the global table, FRR in blue and
BIRD in red use the same IPv4 and IPv6 addresses. The lab checks the routes
in each kernel table, neighbor and RIB queries, link and device loss, and
recovery after a restart.

`RB_IMAGE` and `FRR_IMAGE` default to `frr-run:trixie-10.7.1` (FRR, iproute2,
Python 3 and `pidof`). Build `BIRD_IMAGE` with
`docker build -t bird:v3.4.1-m101 -f tests/interop/Dockerfile.bird3 tests/interop`.
The script prints the artifact directory on exit. Leave `WITH_RELOADS` unset
unless the daemon supports adding and removing VRFs without a restart.

### Prerequisites

- Docker installed and running
- containerlab installed
- `rustbgpd:dev` Docker image built: `docker build --target dev -t rustbgpd:dev .`
  Images record a content hash of their Rust build inputs. The shared interop
  library (`tests/interop/scripts/test-lib.sh`) and `tests/soak/preflight.sh`
  compare it with the current tree and stop on a mismatch, naming both ids.
  The check is skipped when `CI` or `GITHUB_ACTIONS` is set. To check an image
  by hand:

  ```sh
  scripts/source-id.sh --check rustbgpd:dev
  ```

  A mismatch means the image was built from another tree or from a stale
  context. BuildKit does not resend a file whose path, size and mtime are
  unchanged since the last build of that directory, even when its content
  changed. Rebuild from the intended tree, touching the changed files first.
- `bird:v2.20.1-m87` Docker image built: `docker build -t bird:v2.20.1-m87 -f tests/interop/Dockerfile.bird2 tests/interop/`
- For M43 or M101, build the pinned BIRD 3 image below.

### Pinned BIRD 3 images (M43 and M101)

Run from the repository root. The M101 Dockerfile requires both build args;
the M43 Dockerfile keeps defaults for a simple local build. CI passes both
values to both builds.

```sh
bird_version=$(.github/scripts/archive-pin.sh --bird3-version)
bird_sha256=$(.github/scripts/archive-pin.sh "bird-${bird_version}.tar.gz")
docker build --build-arg BIRD_VERSION="$bird_version" --build-arg BIRD_SHA256="$bird_sha256" \
  -t bird:m43-tcpao -f tests/interop/Dockerfile.bird3 tests/interop/
docker build --build-arg BIRD_VERSION="$bird_version" --build-arg BIRD_SHA256="$bird_sha256" \
  -t bird:m101 -f tests/interop/Dockerfile.bird-v332 tests/interop/
```

The current benchmark comparator is `bird:v3.4.1-m101`, built from the same
checksum-pinned source as M101:

```sh
docker build --build-arg BIRD_VERSION="$bird_version" --build-arg BIRD_SHA256="$bird_sha256" \
  -t bird:v3.4.1-m101 -f tests/interop/Dockerfile.bird-v332 tests/interop/
```

The `bird:v3.3.2-m101` tag is a frozen benchmark comparator, separate from
the M101 image that follows the current manifest. Build that historical image
with its recorded source version and checksum:

```sh
docker build --build-arg BIRD_VERSION=3.3.2 \
  --build-arg BIRD_SHA256=21297d7a02edd700ae82de5a630055a9cb88a99e2e7e45551bc7d6c1e5b4de2c \
  -t bird:v3.3.2-m101 -f tests/interop/Dockerfile.bird-v332 tests/interop/
```

### FRR (M0)

```sh
# Deploy topology
sudo containerlab deploy -t tests/interop/m0-frr.clab.yml

# Start rustbgpd
sudo docker exec -d clab-m0-frr-rustbgpd /usr/local/bin/start-rustbgpd.sh

# Watch logs
sudo docker logs -f clab-m0-frr-rustbgpd

# Check FRR session state
sudo docker exec clab-m0-frr-frr vtysh -c "show bgp summary"

# Check Prometheus metrics
sudo docker exec clab-m0-frr-rustbgpd curl -s http://127.0.0.1:9179/metrics

# Tear down
sudo containerlab destroy -t tests/interop/m0-frr.clab.yml
```

### BIRD (M0)

```sh
# Build BIRD image (one-time)
docker build -t bird:v2.20.1-m87 -f tests/interop/Dockerfile.bird2 tests/interop/

# Deploy topology
containerlab deploy -t tests/interop/m0-bird.clab.yml

# Start BIRD (create run dir first)
docker exec clab-m0-bird-bird mkdir -p /run/bird
docker exec -d clab-m0-bird-bird bird -c /etc/bird/bird.conf

# Start rustbgpd
docker exec -d clab-m0-bird-rustbgpd /usr/local/bin/start-rustbgpd.sh

# Check BIRD session state
docker exec clab-m0-bird-bird birdc show protocols rustbgpd

# Check Prometheus metrics (via management IP)
curl -s http://<rustbgpd-mgmt-ip>:9179/metrics

# Tear down
containerlab destroy -t tests/interop/m0-bird.clab.yml
```

### BIRD TCP-AO (M43)

M43 validates TCP-AO startup and the full live add/select/deprecate/delete
lifecycle against pinned BIRD 3 on a Linux kernel with `CONFIG_TCP_AO=y`:

```sh
docker build -t bird:m43-tcpao -f tests/interop/Dockerfile.bird3 tests/interop/
docker build --target dev -t rustbgpd:dev .
containerlab deploy -t tests/interop/m43-tcp-ao-bird.clab.yml
bash tests/interop/scripts/test-m43-tcp-ao-bird.sh
containerlab destroy -t tests/interop/m43-tcp-ao-bird.clab.yml --cleanup
```

The crash-restart receipt uses the same clean topology but is a separate mode:

```sh
containerlab deploy -t tests/interop/m43-tcp-ao-bird.clab.yml
M43_MODE=crash-restart bash tests/interop/scripts/test-m43-tcp-ao-bird.sh
containerlab destroy -t tests/interop/m43-tcp-ao-bird.clab.yml --cleanup
```

The driver first proves that a two-key startup ring establishes with the
preferred key, imports `203.0.113.43/32`, selects Current `2` / RNext `12`, and
reports exactly two redacted MKT rows. BIRD already holds a third nonpreferred
key. A rustbgpd SIGHUP appends its directionally matching successor, converges
desired/applied generation 2, and reports exactly three rows without changing
Current/RNext, BIRD's Established-since token, or the route. The job also runs a
direct kernel receipt for the accepted-child/listener-flip race through a
dynamic `127.0.0.0/24` owner, retaining its logical owner metadata. The
successor-selection extension reuses generation 3 for selection, one-shot
peer-use observation, and predecessor deprecation; if observation is not ready
the driver expects `awaiting_peer` with applied generation 2 and reissues the
identical SIGHUP without a BGP flap. Generation 4 removes both deprecated,
unselected predecessors and must expose exactly the selected successor with
Current `3` / RNext `13` and clean authentication counters. A 100 ms polling
oracle requires the original route at every sample from immediately before
deletion through the authenticated post-delete probe. BIRD then enables a
dedicated probe route; that route must arrive and the survivor's authenticated
`packetsGood` counter must increase while the original Established-since token
and flap count stay unchanged. Finally, the driver restarts BIRD with the
preferred key's secret mismatched and requires fail-closed withdrawal. Unsafe selected- or
nondeprecated-key deletion remains pinned by the focused transport tests rather
than this successful-deletion topology.

The crash-restart mode names and gates three destructive proofs: add-only,
selection/deprecation while `awaiting_peer`, and delete. Every proof SIGKILLs
rustbgpd, requires BIRD to leave Established, and restarts under a new PID from
the last config copied to `/tmp/m43-config.toml`. Recovery must report fresh
generation `1/1` / `idle`, the exact phase inventory, mandatory TCP-AO with
clean failure counters, the expected Current/RNext pair, and the restored route
and session. The copied file is process-restart authority inside the surviving
container. The selection restart deliberately recovers while BIRD still sends
deprecated key `2`: TCP-AO stays authenticated and the route/session recover,
but health is truthfully `degraded` with Current `2` / RNext `13` and the exact
three-key inventory. Only after BIRD selects the successor may the proof require
`healthy` Current `3` / RNext `13`. M43 does not claim container- or host-reboot
persistence.

### RTR transport authentication (local loopback lab)

The daemon-level test runs the in-repo RTR v2 server
with `TCP_MD5SIG` installed on its listener (`RTR_TCP_MD5_KEY`) on loopback —
no containers, but the kernel enforces the key on both ends exactly as it
would across a wire:

```sh
cargo build --bin rustbgpd
bash tests/interop/scripts/test-rtr-tcp-md5.sh
```

The driver proves three outcomes for `[[rpki.cache_servers]] md5_password`:
a matching key syncs (`bgp_rpki_cache_end_of_data_ready` = 1 and
`bgp_rpki_vrps` > 0), a mismatched key never completes the handshake and
is logged as `RTR connection failed` with the key-mismatch hint, and a keyed
client against an unsigned cache also stays down — the client never falls
back to plaintext. TCP-AO on RTR sockets is proven at the socket seam by the
transport crate's loopback tests
(`crates/transport/src/session/tests/authenticated_dial.rs`), which install
the mirrored MKT on a listener and require the same three outcomes; they skip
on kernels without `CONFIG_TCP_AO`.

### Network Layouts

```
FRR:  rustbgpd (10.0.0.1/24, AS 65001) ── eth1 ─── eth1 ── FRR  (10.0.0.2/24, AS 65002)
BIRD: rustbgpd (10.0.1.1/24, AS 65001) ── eth1 ─── eth1 ── BIRD (10.0.1.2/24, AS 65003)
```

IP assignment is done via `exec` commands in the topology YAML. Containerlab
`kind: linux` does not auto-assign IPs.

---

## M0 Test Procedures

### Test 1: Session Establishment

Wait for `"session established"` in rustbgpd logs and `Established` in
FRR's `show bgp summary`. Should complete within 10 seconds.

**Pass criteria:** Both sides report Established. Prometheus
`bgp_session_established_total` >= 1.

### Test 2: Metrics Endpoint

```sh
sudo docker exec clab-m0-frr-rustbgpd curl -s http://127.0.0.1:9179/metrics
```

**Pass criteria:** Endpoint responds with Prometheus text format.
`bgp_session_state_transitions_total` shows the full path:
Idle → Connect → OpenSent → OpenConfirm → Established.

### Test 3: Peer Restart Recovery

```sh
sudo docker exec clab-m0-frr-frr pkill bgpd
sudo docker exec clab-m0-frr-frr /usr/lib/frr/bgpd -d -f /etc/frr/frr.conf
# Wait ~15s
sudo docker exec clab-m0-frr-frr vtysh -c "show bgp summary"
```

**Pass criteria:** Session re-establishes automatically.
`bgp_session_established_total` increments. The auto-reconnect logic in
`PeerSession` injects `ManualStart` when the FSM falls to Idle without an
operator-initiated stop.

### Test 4: TCP Reset Recovery

```sh
sudo docker exec clab-m0-frr-frr vtysh -c "clear bgp *"
# Wait ~15s
sudo docker exec clab-m0-frr-frr vtysh -c "show bgp summary"
```

**Pass criteria:** Session re-establishes. `bgp_notifications_received_total`
shows Cease notifications from FRR.

### Test 5: Full Metrics Verification

After tests 1–4, dump metrics and verify consistency:

- `bgp_session_established_total` = number of establishments (expect 3)
- `bgp_session_flaps_total` = transitions away from Established (expect 2)
- `bgp_session_state_transitions_total` covers all visited FSM states
- `bgp_messages_sent_total` and `bgp_messages_received_total` have open,
  keepalive, and notification counters

---

## FRR Test Results (2026-02-27, FRR 10.3.1)

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established in <10s |
| Metrics endpoint | PASS | Full FSM path in `state_transitions_total` |
| Peer restart recovery | PASS | Auto-reconnect, `established_total`=2 |
| TCP reset recovery | PASS | Cease NOTIFICATIONs received, `established_total`=3 |
| Full metrics dump | PASS | 3 establishments, 2 flaps, all counters consistent |
| **30-min soak** | **PASS** | **35 min, 35/35 checks, 73 keepalives, 0 flaps** |

## BIRD Test Results (2026-02-27, BIRD 2.0.12)

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established in <1s |
| Metrics endpoint | PASS | Full FSM path in `state_transitions_total` |
| Peer restart recovery | PASS | Auto-reconnect after `birdc down`, `established_total`=2 |
| TCP reset recovery | PASS | `birdc restart`, Cease NOTIFICATIONs received, `established_total`=3 |
| Full metrics dump | PASS | 3 establishments, 2 flaps, Cease subcodes 2+4 |
| **30-min soak** | **PASS** | **35 min, 35/35 checks, 0 flaps** |

---

## Per-Peer Notes

### FRR

- Primary CI target. Must not break.
- FRR 10.7.1 used for M0 validation.
- Requires `no bgp ebgp-requires-policy` in config (rustbgpd has no policy
  engine in M0, so FRR would reject the session without this).
- FRR sends Cease NOTIFICATION on `clear bgp *` (good for testing TCP reset
  recovery path).
- `kind: linux` in containerlab — IP addresses assigned via `exec` post-deploy.
- **IPv6 routes missing after a short link flap:** with FRR 10.7.1, an iBGP
  session between global IPv6 addresses can stay up while its link goes down
  for a second. FRR then announces its IPv6 routes with a link-local next hop
  and no global address, until the session is reset. rustbgpd treats those
  routes as withdrawn, because this session needs a global next hop. The same
  happens with eBGP and `no bgp fast-external-failover`. Set
  `neighbor ADDRESS interface IFNAME` on FRR to avoid it, or run
  `clear bgp ADDRESS` after a flap. A fix is open as
  [FRR pull request 17152](https://github.com/FRRouting/frr/pull/17152).

### BIRD

- Primary CI target. Must not break.
- BIRD 2.0.12 (Debian bookworm package) used for M0 validation.
- Custom Docker image built from `tests/interop/Dockerfile.bird` (Debian bookworm + bird2).
- `/run/bird` directory must be created before starting bird (not present in
  the base image; bird needs it for `bird.ctl` socket).
- BIRD sends an empty UPDATE immediately after session establishment (since
  `export none` is configured). rustbgpd receives this as a valid update.
- BIRD sends Cease/Administrative Shutdown (subcode 2) on `birdc down` and
  Cease/Administrative Reset (subcode 4) on `birdc restart`.
- `kind: linux` in containerlab — IP addresses assigned via `exec` post-deploy.

### GoBGP

- CI target. The aggregate `check` job of `interop.yml` and
  `kernel-dataplane.yml` includes their GoBGP labs, so a failed lab fails the
  workflow.
- Used as a peer, not as reference implementation.

---

## Malformed OPEN Test Results (2026-02-27, FRR 10.3.1)

Config: `tests/interop/configs/rustbgpd-frr-badopen.toml` — rustbgpd expects
`remote_asn=65099` but FRR sends AS 65002.

| Check | Result | Details |
|-------|--------|---------|
| NOTIFICATION sent | PASS | Code 2 (Open Message), Subcode 2 (Bad Peer AS) |
| TCP closed after NOTIFICATION | PASS | Connection torn down immediately |
| No hot reconnect loop | PASS | Deferred reconnect timer (`connect_retry_secs`, default 5s) prevents rapid cycling |
| Reconnect fires on schedule | PASS | Second attempt follows `connect_retry_secs` after first rejection |

Previously this scenario caused a hot loop (29K+ cycles / 10s) because
auto-reconnect injected `ManualStart` synchronously. Fixed by adding a
`reconnect_timer` to `PeerSession` that defers reconnection by
`connect_retry_secs`. This malformed-OPEN path uses the fixed Idle reconnect
guard; TCP-level connection refusals use the separate fast-retry /
exponential-backoff path.

---

## Cease Subcode Compatibility

rustbgpd latches the peer down and sends Cease/1 (Maximum Number of Prefixes
Reached) when a per-peer `max_prefixes` limit is exceeded without negotiated
Notification GR. With the RFC 8538 N-bit, outer Cease/9 (Hard Reset)
encapsulates the complete Cease/1 reason/data so the over-limit routes are not
retained as stale.

| Peer | Accepts Cease/1 (Max Prefixes) | Clean Teardown | Notes |
|------|-------------------------------|----------------|-------|
| FRR 10.7.1 | Yes | Yes | Reports "Cease/Maximum Number of Prefixes Reached"; peer remains latched until explicit enable (M26) |
| BIRD | TBD | TBD | — |
| GoBGP | TBD | TBD | — |

`max_prefix_action = "block"` and `"warning"` send no NOTIFICATION at all. M26
also runs both against FRR 10.7.1: a `block` episode ends with one
ROUTE-REFRESH, FRR replays, and the withheld prefix is installed with the
session Established throughout. BIRD and GoBGP replay behavior after a
`block` episode is untested.

---

## M1 Test Procedures

### Prerequisites (in addition to M0)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m1-frr.clab.yml`

### Network Layout

```
M1 FRR: rustbgpd (10.0.0.1/24, AS 65001) ── eth1 ─── eth1 ── FRR (10.0.0.2/24, AS 65002)
```

FRR advertises: 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16 via `network` statements.

### Test 1: Routes Appear in RIB

After session reaches Established, wait for UPDATEs to propagate (typically <5s).
The topology uses the repository's public test-only operator token. The
automated M1 driver adds this header through the shared helper; for a manual
query, load the same fixture:

```sh
TOKEN=$(cat tests/fixtures/grpc-test-only-operator.token)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"neighbor_address": "10.0.0.2"}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.RibService/ListReceivedRoutes
```

**Pass criteria:** Response contains 3 routes with prefixes 192.168.1.0,
192.168.2.0, and 10.10.0.0.

### Test 2: Route Attributes Correct

From the same gRPC response, verify:
- `origin` = 0 (IGP) — FRR `network` statements produce IGP origin
- `as_path` contains 65002
- `next_hop` = "10.0.0.2"

### Test 3: Route Withdrawal

Remove a network from FRR:

```sh
docker exec clab-m1-frr-frr vtysh -c "conf t" -c "router bgp 65002" \
  -c "address-family ipv4 unicast" -c "no network 192.168.2.0/24" -c "end"
```

Wait ~5s, then query again.

**Pass criteria:** 192.168.2.0/24 is no longer in the response. Other routes remain.

### Test 4: Peer Restart — RIB Cleared and Repopulated

Kill FRR's bgpd, wait for session teardown, restart bgpd.

**Pass criteria:** RIB is empty after peer down, then repopulated with 3 routes
after session re-establishes.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m1-frr.sh
```

Runs all 4 tests automatically. Requires containerlab topology deployed and
`grpcurl` on the host.

---

## M1 FRR Test Results (2026-02-27, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m1-frr.sh` — **15 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established on first attempt |
| Routes received (3/3) | PASS | 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16 |
| ORIGIN attribute | PASS | IGP (proto3 default zero) |
| AS_PATH attribute | PASS | Contains 65002 |
| NEXT_HOP attribute | PASS | 10.0.0.2 |
| totalCount field | PASS | Present in gRPC response |
| Route withdrawal | PASS | 192.168.2.0/24 removed after `no network` |
| Remaining routes after withdrawal | PASS | 192.168.1.0/24 still present |
| RIB cleared on peer down | PASS | Empty after bgpd killed |
| Peer restart recovery | PASS | Session re-established (~33s, watchfrr + reconnect timer) |
| RIB repopulated after restart | PASS | 3/3 routes restored |

Note: Test 4 (peer restart) relies on watchfrr auto-restarting bgpd after
`killall -9`. rustbgpd reconnects after `connect_retry_secs` (default 5s);
repeated TCP-level connection refusals use the separate fast-retry /
exponential-backoff path.

---

## M2 Test Procedures

M2 reuses the M1 containerlab topology (`m1-frr.clab.yml`) — FRR advertising
3 prefixes to rustbgpd. With a single peer, the Loc-RIB best routes should
match the Adj-RIB-In received routes, with `best: true` set.

### Test 1: ListBestRoutes Returns Correct Routes

```sh
TOKEN=$(cat tests/fixtures/grpc-test-only-operator.token)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.RibService/ListBestRoutes
```

**Pass criteria:** Response contains 3 routes with `best: true`, correct
`peerAddress` (10.0.0.2), and matching prefixes/attributes.

### Test 2: ListBestRoutes Pagination

```sh
GRPC_ADDR="<rustbgpd-mgmt-ip>:50051"
TOKEN=$(cat tests/fixtures/grpc-test-only-operator.token)
best_page() {
  grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
    -H "authorization: Bearer $TOKEN" -d "$1" \
    "$GRPC_ADDR" rustbgpd.v1.RibService/ListBestRoutes
}

first=$(best_page '{"page_size": 2}')
printf '%s\n' "$first"
next=$(printf '%s\n' "$first" | jq -er '.nextPageToken | select(length > 0)') &&
  best_page "$(jq -nc --arg token "$next" '{page_size: 2, page_token: $token}')"
```

**Pass criteria:** Page 1 returns 2 routes and a nonempty `nextPageToken`.
Pass that opaque token unchanged. Page 2 returns the remaining route and
an empty or absent `nextPageToken`.

### Test 3: M1 Regression (all existing tests still pass)

```sh
bash tests/interop/scripts/test-m1-frr.sh
```

**Pass criteria:** 15/15 tests pass — route receipt, attributes, withdrawal,
peer restart recovery all unaffected by M2 changes.

---

## M2 FRR Test Results (2026-02-27, FRR 10.3.1)

| Test | Result | Details |
|------|--------|---------|
| M1 regression (15 tests) | PASS | All 15 automated tests pass |
| ListBestRoutes — 3 routes | PASS | All 3 prefixes with `best: true` |
| ListBestRoutes — peerAddress | PASS | `10.0.0.2` from `route.peer` field |
| ListBestRoutes — attributes | PASS | AS_PATH=[65002], NEXT_HOP=10.0.0.2 |
| ListBestRoutes — pagination (page 1) | PASS | 2 routes, nextPageToken="2" |
| ListBestRoutes — pagination (page 2) | PASS | 1 route, no nextPageToken |

---

## M3 Test Procedures

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m3-frr.clab.yml`

### Network Layout

```
M3 FRR (4-node):

  rustbgpd (AS 65001)
  eth1: 10.0.0.1/24        eth2: 10.0.1.1/24        eth3: 10.0.2.1/24
       │                         │                         │
       │                         │                         │
  eth1: 10.0.0.2/24        eth1: 10.0.1.2/24        eth1: 10.0.2.2/24
  FRR-A (AS 65002)          FRR-B (AS 65003)          FRR-C (AS 65001, iBGP)
```

FRR-A advertises: 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16 via `network` statements.
FRR-B receives only (no route advertisements). FRR-C is an iBGP receiver with
IPv4 and IPv6 unicast over IPv4 transport and no `local_ipv6_nexthop`. The
script's last test injects `172.17.0.0/16` with next hop `0.0.0.0` and checks
that each FRR peer receives that session's rustbgpd address as the next hop
(FRR-C through its pre-policy Adj-RIB-In), that an injected IPv6 route with
next hop `::` is refused for FRR-C while the session stays up, and the
`AddPath` / `DeletePath` outcomes.

The topology uses the repository's public test-only operator token. Load it
before running any of the manual gRPC commands below:

```sh
TOKEN=$(cat tests/fixtures/grpc-test-only-operator.token)
```

### Test 1: Route Redistribution

After sessions reach Established, FRR-A's routes should propagate through
rustbgpd to FRR-B.

```sh
docker exec clab-m3-frr-frrb vtysh -c "show bgp ipv4 unicast"
```

**Pass criteria:** FRR-B sees 3 routes from FRR-A with AS_PATH `65001 65002`.

### Test 2: Split Horizon

FRR-A should NOT receive its own routes back from rustbgpd.

```sh
docker exec clab-m3-frr-frra vtysh -c "show bgp ipv4 unicast"
```

**Pass criteria:** FRR-A sees only its own locally-originated routes, not
routes reflected back through rustbgpd.

### Test 3: Route Injection

Inject a route via gRPC and verify both peers receive it.

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"prefix": "10.99.0.0", "prefix_length": 24, "next_hop": "10.0.0.1"}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.InjectionService/AddPath

docker exec clab-m3-frr-frra vtysh -c "show bgp ipv4 unicast 10.99.0.0/24"
docker exec clab-m3-frr-frrb vtysh -c "show bgp ipv4 unicast 10.99.0.0/24"
```

**Pass criteria:** Both FRR-A and FRR-B see 10.99.0.0/24 with AS_PATH `65001`.

### Test 4: Withdrawal Propagation

Remove a network from FRR-A and verify FRR-B sees the withdrawal.

```sh
docker exec clab-m3-frr-frra vtysh -c "conf t" -c "router bgp 65002" \
  -c "address-family ipv4 unicast" -c "no network 192.168.2.0/24" -c "end"
```

**Pass criteria:** FRR-B no longer sees 192.168.2.0/24.

### Test 5: DeletePath

Withdraw the injected route via gRPC.

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"prefix": "10.99.0.0", "prefix_length": 24}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.InjectionService/DeletePath
```

**Pass criteria:** Both FRR-A and FRR-B no longer see 10.99.0.0/24.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m3-frr.sh
```

Runs all 5 tests automatically. Requires containerlab topology deployed and
`grpcurl` on the host.

---

## M3 FRR Test Results (2026-02-27, FRR 10.3.1)

| Test | Result | Details |
|------|--------|---------|
| Route redistribution (A→B) | PASS | FRR-B sees 3 routes with AS_PATH 65001 65002 |
| Split horizon | PASS | FRR-A does not receive its own routes back |
| Route injection | PASS | Both peers see 10.99.0.0/24 after AddPath |
| Withdrawal propagation | PASS | FRR-B drops 192.168.2.0/24 after FRR-A withdraws |
| DeletePath | PASS | Both peers drop 10.99.0.0/24 after DeletePath |

---

## M4 Test Procedures

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m4-frr.clab.yml`

### Network Layout

```
M4 FRR (10-node):

                        rustbgpd (AS 65001)
        eth1: 10.0.10.1   ...   eth10: 10.0.19.1
             │                        │
     10.0.10.2/24              10.0.19.2/24
     FRR-01 (AS 65010)   ...  FRR-10 (AS 65019)
```

8 FRR peers are statically configured (FRR-01 through FRR-08).
Test 5 adds FRR-09 via gRPC. FRR-10 is in the topology but stays unconfigured.
Each FRR peer advertises 2 prefixes (172.16.x0.0/24, 172.16.x1.0/24).
FRR-01 has a per-peer export policy: deny 10.0.0.0/8 le 32.

The topology uses the repository's public test-only operator token. Load it
before running any of the manual gRPC commands below:

```sh
TOKEN=$(cat tests/fixtures/grpc-test-only-operator.token)
```

### Test 1: All 8 Static Sessions Establish

Wait for all 8 FRR peers to report `Established` via `show bgp neighbors`.

**Pass criteria:** All 8 sessions reach Established within 90s.

### Test 2: ListNeighbors Returns 8 Peers

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.NeighborService/ListNeighbors
```

**Pass criteria:** Response contains 8 neighbors with `SESSION_STATE_ESTABLISHED`.

### Test 3: Received Routes from All Peers

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.RibService/ListReceivedRoutes
```

**Pass criteria:** At least 16 routes received (2 per peer × 8 peers).
In practice, routes redistributed between peers may increase the total.

### Test 4: Per-Peer Export Policy

Inject 10.99.0.0/24 via `AddPath`. FRR-01 (with deny 10.0.0.0/8 le 32
export policy) should NOT see it. FRR-02 (no per-peer policy) should see it.

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"prefix": "10.99.0.0", "prefix_length": 24, "next_hop": "10.0.10.1"}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.InjectionService/AddPath

docker exec clab-m4-frr-frr-01 vtysh -c "show bgp ipv4 unicast 10.99.0.0/24 json"
docker exec clab-m4-frr-frr-02 vtysh -c "show bgp ipv4 unicast 10.99.0.0/24 json"
```

**Pass criteria:** FRR-01 does not have 10.99.0.0/24. FRR-02 does.

### Test 5: Dynamic AddNeighbor

Add FRR-09 (AS 65018) via gRPC. Verify session establishes and ListNeighbors
returns 9.

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"intent": {"config": {"address": "10.0.18.2", "remote_asn": 65018, "description": "frr-09-dynamic"}, "overrideMask": {"paths": []}}}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.NeighborService/AddNeighbor
```

**Pass criteria:** FRR-09 session reaches Established. ListNeighbors returns 9.

### Test 6: Dynamic DeleteNeighbor

Delete FRR-09 via gRPC. Verify ListNeighbors returns 8 again.

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"address": "10.0.18.2"}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.NeighborService/DeleteNeighbor
```

**Pass criteria:** ListNeighbors returns 8.

### Test 7: Enable/Disable Neighbor

Disable FRR-01 via `DisableNeighbor`, verify session drops. Re-enable via
`EnableNeighbor`, verify session re-establishes.

```sh
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"address": "10.0.10.2", "reason": "test"}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.NeighborService/DisableNeighbor

# Wait 5s, verify FRR-01 is not Established

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $TOKEN" \
  -d '{"address": "10.0.10.2"}' \
  <rustbgpd-mgmt-ip>:50051 rustbgpd.v1.NeighborService/EnableNeighbor
```

**Pass criteria:** FRR-01 drops to Active/Idle after disable, then
re-establishes after enable.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m4-frr.sh
```

Runs all 7 tests automatically. Requires containerlab topology deployed,
rustbgpd started, and `grpcurl` on the host.

---

## M4 FRR Test Results (2026-02-27, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m4-frr.sh` — **17 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Static sessions (8/8) | PASS | All 8 sessions established on first attempt |
| ListNeighbors count | PASS | Returned 8 peers with SESSION_STATE_ESTABLISHED |
| Received routes | PASS | 30 routes received (>= 16 expected) |
| Per-peer export policy (FRR-01 deny) | PASS | FRR-01 correctly denied 10.99.0.0/24 |
| Per-peer export policy (FRR-02 allow) | PASS | FRR-02 received 10.99.0.0/24 |
| Dynamic AddNeighbor (FRR-09) | PASS | Session established, ListNeighbors returned 9 |
| Dynamic DeleteNeighbor (FRR-09) | PASS | ListNeighbors returned 8 after deletion |
| DisableNeighbor (FRR-01) | PASS | Session dropped to Active state |
| EnableNeighbor (FRR-01) | PASS | Session re-established on first attempt |

---

## M10 Test Procedures (MP-BGP / IPv6 Unicast)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m10-frr-ipv6.clab.yml`

### Network Layout

```
M10 FRR (dual-stack):

  rustbgpd (AS 65001)               FRR (AS 65002)
  eth1: 10.0.0.1/24                 eth1: 10.0.0.2/24
  eth1: fd00::1/64                  eth1: fd00::2/64
       │                                 │
       └─────────── eth1 ────────────────┘
```

BGP session over IPv4 (10.0.0.1 ↔ 10.0.0.2) with MP-BGP IPv6 unicast negotiated.

FRR advertises:
- IPv4: 192.168.1.0/24, 10.10.0.0/16
- IPv6: 2001:db8:1::/48, 2001:db8:2::/48

### Test 1: Session with IPv6 AFI/SAFI Capability

Wait for session to reach Established. Verify FRR sees IPv6 unicast AFI/SAFI
negotiated in the neighbor capabilities.

**Pass criteria:** `ipv6Unicast` appears in FRR's `show bgp neighbors` JSON.

### Test 2: IPv4 Routes Received (backward compat)

Query received routes via gRPC and verify IPv4 prefixes are present.

**Pass criteria:** 192.168.1.0 and 10.10.0.0 in Adj-RIB-In.

### Test 3: IPv6 Routes Received via MP_REACH_NLRI

Query received routes and verify IPv6 prefixes are present.

**Pass criteria:** 2001:db8:1:: and 2001:db8:2:: in Adj-RIB-In.

### Test 4: IPv6 Routes in Best Routes (Loc-RIB)

Query best routes and verify IPv6 prefixes appear.

**Pass criteria:** 2001:db8:1:: and 2001:db8:2:: in Loc-RIB.

### Test 5: IPv6 Route Withdrawal

Withdraw 2001:db8:2::/48 from FRR, verify it disappears from rustbgpd's RIB.
Other routes (IPv4 + remaining IPv6) must still be present.

**Pass criteria:** 2001:db8:2:: withdrawn; 2001:db8:1:: and 192.168.1.0 still present.

### Test 6: IPv6 Route Injection via gRPC

Inject 2001:db8:ff::/48 via `AddPath`, verify it appears in best routes.
Clean up via `DeletePath`.

**Pass criteria:** Injected prefix appears in Loc-RIB.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m10-frr-ipv6.sh
```

Runs all 6 tests automatically. Requires containerlab topology deployed and
`grpcurl` on the host.

---

## M11 Test Procedures (Graceful Restart — RFC 4724)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m11-gr-frr.clab.yml`

### Network Layout

```
M11 GR FRR:
  rustbgpd (10.0.0.1/24, AS 65001) ── eth1 ─── eth1 ── FRR (10.0.0.2/24, AS 65002)
```

FRR has `bgp graceful-restart` with `restart-time 30`. rustbgpd has
`gr_restart_time = 30`, `gr_stale_routes_time = 30`. Short timers keep tests fast.

FRR advertises: 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16.

### Test 1: GR Capability Negotiated

After session reaches Established, verify FRR reports GR capability in
`show bgp neighbors` JSON. Verify `bgp_gr_stale_routes` = 0 in steady state.

**Pass criteria:** FRR sees GR capability. No stale routes in steady state.

### Test 2: Peer Restart Preserves Routes (Stale Marking)

Kill FRR's bgpd (`killall -9 bgpd`). Wait for rustbgpd to detect session down.
Query metrics to verify GR is active and routes are preserved as stale.

**Pass criteria:** `bgp_gr_active_peers` >= 1, `bgp_gr_stale_routes` >= 3,
routes still present in RIB.

### Test 3: End-of-RIB Clears Stale Flag

watchfrr restarts bgpd automatically. Wait for session re-establishment.
After FRR sends its routes + EoR, stale flags should be cleared.

**Pass criteria:** `bgp_gr_stale_routes` = 0, `bgp_gr_active_peers` = 0,
routes still present and valid.

### Test 4: GR Timer Expiry Sweeps Stale Routes

Kill FRR's bgpd AND watchfrr (prevent restart). Wait for GR restart timer
to expire (30s). Stale routes should be swept from the RIB.

**Pass criteria:** `bgp_gr_stale_routes` = 0, peer routes removed from RIB,
`bgp_gr_timer_expired_total` >= 1.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m11-gr-frr.sh
```

Runs all 4 tests automatically. Tests 1–3 run sequentially (test 2 kills bgpd,
test 3 waits for watchfrr to restart it). Test 4 kills both bgpd and watchfrr
to force timer expiry.

---

## M11 GR FRR Test Results (2026-03-01, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m11-gr-frr.sh` — **17 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established on first attempt |
| Routes received (3/3) | PASS | All 3 prefixes in RIB on first attempt |
| GR capability in FRR neighbor state | PASS | `gracefulRestart` present in JSON |
| No stale routes in steady state | PASS | `bgp_gr_stale_routes` = 0 |
| GR active after peer kill | PASS | `bgp_gr_active_peers` = 1 |
| Routes preserved as stale | PASS | 3 stale routes during GR |
| Routes in RIB during GR | PASS | 3 routes still present |
| Session re-established after bgpd restart | PASS | watchfrr restarted bgpd, established on attempt 5 |
| Stale cleared after EoR | PASS | `bgp_gr_stale_routes` = 0 |
| GR completed after EoR | PASS | `bgp_gr_active_peers` = 0 |
| Routes valid after GR | PASS | 3 routes still present |
| GR active after kill (no watchfrr) | PASS | `bgp_gr_active_peers` = 1 |
| Routes stale during timer wait | PASS | 3 stale routes |
| Stale swept after timer expiry | PASS | `bgp_gr_stale_routes` = 0 |
| RIB cleared after sweep | PASS | 0 routes from peer |
| Timer expired counter | PASS | `bgp_gr_timer_expired_total` = 1 |
| GR completed after expiry | PASS | `bgp_gr_active_peers` = 0 |

---

## M12 Test Procedures (Extended Communities — RFC 4360)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m12-ec-frr.clab.yml`

### Network Layout

```
M12 EC FRR:
  rustbgpd (10.0.0.1/24, AS 65001) ── eth1 ─── eth1 ── FRR (10.0.0.2/24, AS 65002)
```

FRR has a route-map `EC_OUT` that applies `set extcommunity rt 65002:100` to
all outbound routes. FRR advertises: 192.168.1.0/24, 192.168.2.0/24.

### Test 1: Routes Received with Extended Communities

After session reaches Established, verify routes have the `extendedCommunities`
field populated in the gRPC response.

**Pass criteria:** Both prefixes present, `extendedCommunities` field non-empty.

### Test 2: Extended Community Values Correct

Verify the raw uint64 value matches the expected encoding for RT:65002:100
(2-octet AS specific, type 0x00, subtype 0x02).

**Pass criteria:** Decimal value `842131417596004` (= `0x0002FDEA00000064`)
appears in the route data. Both routes carry the EC.

### Test 3: Inject Route with Extended Community

Inject 10.99.0.0/24 via `AddPath` with RT:65001:42. Verify the injected route
appears in best routes with the correct EC value.

**Pass criteria:** Injected route in Loc-RIB with EC value `842127122628650`.

### Test 4: Extended Communities in Best Routes

Verify FRR-originated routes also carry extended communities in ListBestRoutes
(not just ListReceivedRoutes).

**Pass criteria:** RT:65002:100 present in best routes for FRR prefixes.

### Test 5: Delete Injected Route

Delete 10.99.0.0/24 via `DeletePath`. Verify removal. FRR routes must remain.

**Pass criteria:** Injected route removed, FRR routes still present.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m12-ec-frr.sh
```

Runs all 5 tests automatically. Requires containerlab topology deployed and
`grpcurl` on the host.

---

## M12 EC FRR Test Results (2026-03-01, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m12-ec-frr.sh` — **14 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established on attempt 30 |
| Routes received (2/2) | PASS | Both prefixes in RIB |
| extendedCommunities field present | PASS | Field populated in gRPC response |
| RT:65002:100 value correct | PASS | Decimal 842131417596004 matches |
| Both routes have ECs | PASS | 2 routes with extendedCommunities |
| AddPath with EC accepted | PASS | 10.99.0.0/24 injected with RT:65001:42 |
| Injected route in best routes | PASS | Present in Loc-RIB |
| Injected EC value correct | PASS | Decimal 842127122628650 matches |
| FRR route in best routes | PASS | 192.168.1.0/24 present |
| RT:65002:100 in best routes | PASS | EC preserved through best-path selection |
| DeletePath removes injected route | PASS | 10.99.0.0/24 removed |
| FRR routes survive deletion | PASS | 192.168.1.0/24 still present |

---

## M13 Test Procedures (Policy Engine)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m13-policy-frr.clab.yml`

### Network Layout

```
M13 Policy (3-node):

  FRR-A (AS 65002)          rustbgpd (AS 65001)          FRR-B (AS 65003)
  eth1: 10.0.0.2/24  ────  eth1: 10.0.0.1/24
                            eth2: 10.0.1.1/24  ────  eth1: 10.0.1.2/24
```

FRR-A advertises: 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16.
FRR-B receives only (no route advertisements).

rustbgpd import chain (named policies, GoBGP-style accumulation):
1. `deny-long-prefixes` — deny /25 and longer
2. `tag-internal` — add community 65001:100 to 10.0.0.0/8 le 16
3. `set-lp-upstream` — set LOCAL_PREF 200 for AS_PATH matching `_65002_`

rustbgpd export policy (inline first-match):
1. Deny 10.10.0.0/16
2. Permit all with MED 50 + AS_PATH prepend 65001 ×2

### Test 1: Import LOCAL_PREF

Verify 192.168.1.0/24 has LOCAL_PREF 200 (AS_PATH regex match).

### Test 2: Import Community Add

Verify 10.10.0.0/16 has standard community 65001:100 (prefix match via chain accumulation).

### Test 3: Export Deny

Verify 10.10.0.0/16 is NOT present on FRR-B. Other prefixes must be present.

### Test 4: Export MED

Verify 192.168.1.0/24 has MED 50 on FRR-B.

### Test 5: Export AS_PATH Prepend

Verify AS_PATH on FRR-B has 3× 65001 (1 natural eBGP + 2 prepended) followed by 65002.

### Test 6: Import LOCAL_PREF All Routes

Verify all 3 routes from AS 65002 have LOCAL_PREF 200.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m13-policy-frr.sh
```

---

## M13 Policy FRR Test Results (2026-03-06, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m13-policy-frr.sh` — **15 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment (FRR-A) | PASS | Established on first attempt |
| Session establishment (FRR-B) | PASS | Established on first attempt |
| Routes received (3/3) | PASS | All 3 prefixes in RIB |
| FRR-B routes (2/2) | PASS | 10.10.0.0/16 correctly denied |
| Import LOCAL_PREF 200 | PASS | 192.168.1.0/24 has LOCAL_PREF 200 |
| Import community 65001:100 | PASS | 10.10.0.0/16 has community via chain accumulation |
| LOCAL_PREF all routes | PASS | All 3 routes from AS 65002 have LOCAL_PREF 200 |
| Export deny 10.10.0.0/16 | PASS | Not present on FRR-B |
| Export permit 192.168.x.0 | PASS | Both /24 prefixes on FRR-B |
| Export MED 50 | PASS | 192.168.1.0/24 MED=50 on FRR-B |
| Export AS_PATH prepend | PASS | 3× 65001 (1 natural + 2 prepended) |
| AS_PATH origin AS | PASS | 65002 present in AS_PATH |

---

## M14 Test Procedures (Route Reflector — RFC 4456)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m14-rr-frr.clab.yml`

### Network Layout

```
M14 Route Reflector (3-node iBGP):

  FRR-Client1 (AS 65001)          rustbgpd RR (AS 65001)          FRR-Client2 (AS 65001)
  eth1: 10.0.0.2/24  ────────  eth1: 10.0.0.1/24
  router-id: 10.0.0.2            cluster_id: 10.0.0.1
                                  eth2: 10.0.1.1/24  ────────  eth1: 10.0.1.2/24
                                                                 router-id: 10.0.1.2
```

rustbgpd is the route reflector with `cluster_id = "10.0.0.1"` and both neighbors
marked `route_reflector_client = true`.

Client1 advertises: 192.168.10.0/24, 192.168.11.0/24.
Client2 advertises: 192.168.20.0/24.

### Test 1: Client1 Routes Reflected to Client2

Verify FRR-Client2 receives 192.168.10.0/24 and 192.168.11.0/24.

### Test 2: Client2 Routes Reflected to Client1

Verify FRR-Client1 receives 192.168.20.0/24.

### Test 3: ORIGINATOR_ID Set Correctly

Verify reflected routes carry ORIGINATOR_ID matching the originator's router-id.

### Test 4: CLUSTER_LIST Contains RR Cluster ID

Verify reflected routes carry CLUSTER_LIST containing 10.0.0.1.

### Test 5: RR RIB Has All Routes

Verify rustbgpd's Loc-RIB has all 3 routes.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m14-rr-frr.sh
```

---

## M14 RR FRR Test Results (2026-03-06, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m14-rr-frr.sh` — **14 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment (Client1) | PASS | Established on first attempt |
| Session establishment (Client2) | PASS | Established on first attempt |
| Routes received (3/3) | PASS | All 3 prefixes in RIB |
| Client2 has Client1 routes | PASS | 192.168.10.0/24, 192.168.11.0/24 reflected |
| Client1 has Client2 routes | PASS | 192.168.20.0/24 reflected |
| RR RIB complete | PASS | All 3 routes in Loc-RIB |
| Client1→Client2 reflection | PASS | Both /24 prefixes reflected |
| Client2→Client1 reflection | PASS | 192.168.20.0/24 reflected |
| ORIGINATOR_ID (Client1) | PASS | 10.0.0.2 (Client1's router-id) |
| ORIGINATOR_ID (Client2) | PASS | 10.0.1.2 (Client2's router-id) |
| CLUSTER_LIST | PASS | 10.0.0.1 present in route attributes |

---

## M15 Test Procedures (Route Refresh — RFC 2918 + RFC 7313)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m15-rr-frr.clab.yml`

### Network Layout

```
M15 Route Refresh:
  rustbgpd (10.0.0.1/24, AS 65001) ── eth1 ─── eth1 ── FRR (10.0.0.2/24, AS 65002)
```

rustbgpd has an import policy setting LOCAL_PREF 150. FRR advertises 192.168.1.0/24
and 192.168.2.0/24. A third route (10.99.0.0/24) is added dynamically by FRR during
the test.

### Test 1: Initial Routes with Import Policy

Verify routes arrive with LOCAL_PREF 150 from the import policy.

### Test 2: SoftResetIn Triggers Re-advertisement

Trigger `SoftResetIn` via gRPC. Verify the session remains Established (no flap)
and all routes are still present.

### Test 3: Import Policy After SoftResetIn

Verify LOCAL_PREF 150 is still applied after the soft reset.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m15-rr-frr.sh
```

---

## M15 Route Refresh FRR Test Results (2026-03-06, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m15-rr-frr.sh` — **10 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established on first attempt |
| Routes received (2/2) | PASS | Both prefixes in RIB |
| 192.168.1.0/24 present | PASS | In received routes |
| 192.168.2.0/24 present | PASS | In received routes |
| LOCAL_PREF = 150 on import | PASS | Import policy applied |
| New route received | PASS | 10.99.0.0/24 via normal UPDATE |
| SoftResetIn RPC completed | PASS | gRPC call succeeded |
| Session stable after SoftResetIn | PASS | Established, no flap |
| All routes after SoftResetIn | PASS | 3 routes still present |
| LOCAL_PREF after SoftResetIn | PASS | 150 still applied |

---

## M16 Test Procedures (LLGR — RFC 9494)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m16-llgr-frr.clab.yml`

### Network Layout

```
M16 LLGR:
  rustbgpd (10.0.0.1, fd00:16::1, AS 65001)
      ── eth1 ─── eth1 ──
  FRR      (10.0.0.2, fd00:16::2, AS 65002)
```

The BGP session uses the IPv4 endpoints and negotiates IPv4 and IPv6 unicast.
rustbgpd has `graceful_restart = true`, `gr_restart_time = 15`, and
`llgr_stale_time = 60`. FRR has `bgp graceful-restart`, a 15-second restart
timer, and `bgp long-lived-graceful-restart stale-time 30`. FRR originates
`192.168.1.0/24`, `192.168.2.0/24`, and `2001:db8:16::/48`.

### Test 1: Initial Routes Received

Require the exact two-route IPv4 and one-route IPv6 inventory fresh. Structured
neighbor state must show both MP and GR families on rustbgpd and FRR, LLGR
advertised and received, 15-second GR timers, per-family LLGR timers, exact
FRR export counts, and EoR sent for both families. The driver deliberately
does not use FRR's incomplete per-peer LLGR family view.

### Test 2: GR → LLGR Transition

Pause watchfrr and kill FRR's bgpd once. Bounded polls require the exact
dual-stack inventory first GR-stale and then LLGR-stale. The GR-active gauge
must remain exactly one, the session-flap counter must advance exactly once,
and `bgp_gr_timer_expired_total` must advance exactly once at LLGR promotion.

### Test 3: Reconnect Clears LLGR-Stale

Resume watchfrr for one bgpd relaunch. A new process ID, exactly one cumulative
session flap, repeated capability/timer assertions, FRR EoR for both families,
the exact fresh 2+1 inventory, and `bgp_gr_active_peers = 0` close the receipt.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m16-llgr-frr.sh
```

---

## M16 LLGR FRR Test Results (2026-08-28, FRR 10.3.1)

Automated local exact-head test:
`bash tests/interop/scripts/test-m16-llgr-frr.sh` — **20 passed, 0 failed.**
The same M16 driver runs immediately after M10 in the hosted `m10` interop job.

| Test | Result | Details |
|------|--------|---------|
| Dual-stack negotiation | PASS | Both peers show IPv4/IPv6 MP and GR; FRR shows LLGR advertised/received and exact per-family LLGR timers |
| Initial inventory + EoR | PASS | Exact IPv4 2 + IPv6 1 fresh routes; FRR sent EoR for both families |
| GR-stale phase | PASS | All three exact routes GR-stale; GR-active 1; cumulative flap count +1 |
| LLGR promotion | PASS | All three exact routes LLGR-stale; GR timer counter exactly +1 |
| Single relaunch | PASS | watchfrr starts one new bgpd process; rustbgpd observes exactly one flap total |
| Reconciliation | PASS | Both-family EoR restores the exact fresh 2+1 inventory; GR-active returns to 0 |

---

## M17 Test Procedures (Add-Path — RFC 7911)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m17-addpath-frr.clab.yml`

### Network Layout

```
M17 Add-Path (4-node):

  FRR-A (AS 65002)            rustbgpd (AS 65001)             FRR-Client (AS 65004)
  eth1: 10.0.0.2/24  ────  eth1: 10.0.0.1/24                 add_path send=true
                             eth2: 10.0.1.1/24  ────  ...       send_max=4
  FRR-B (AS 65003)           eth3: 10.0.2.1/24  ────  eth1: 10.0.2.2/24
  eth1: 10.0.1.2/24  ────
```

FRR-A and FRR-B both advertise 192.168.10.0/24 (shared prefix with different AS_PATHs).
FRR-A also advertises 192.168.1.0/24; FRR-B also advertises 192.168.2.0/24.

FRR-Client has `neighbor X addpath-rx-all-paths` to accept multiple paths.

### Test 1: Routes from Both Source Peers

Verify all 4 routes appear in Adj-RIB-In (2 from FRR-A, 2 from FRR-B).

### Test 2: Multi-path on Client

Verify FRR-Client receives 2 paths for 192.168.10.0/24.

### Test 3: Distinct Path IDs

Verify the 2 advertised routes for 192.168.10.0/24 have distinct `path_id` values.

### Test 4: Unique Prefixes Forwarded

Verify unique prefixes (192.168.1.0/24, 192.168.2.0/24) are advertised to the client.

### Test 5: Different AS_PATHs

Verify the two paths for 192.168.10.0/24 on FRR-Client have different AS_PATHs
(one via AS 65002, one via AS 65003). Note: eBGP next-hop-self means both paths
share the same next-hop (rustbgpd's address), so AS_PATH is the correct differentiator.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m17-addpath-frr.sh
```

---

## M17 Add-Path FRR Test Results (2026-03-07, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m17-addpath-frr.sh` — **15 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment (FRR-A) | PASS | Established on first attempt |
| Session establishment (FRR-B) | PASS | Established |
| Session establishment (FRR-Client) | PASS | Established |
| Routes received (4/4) | PASS | All 4 routes in RIB |
| FRR-A 192.168.10.0 present | PASS | Shared prefix from source A |
| FRR-A 192.168.1.0 present | PASS | Unique prefix from source A |
| FRR-B 192.168.10.0 present | PASS | Shared prefix from source B |
| FRR-B 192.168.2.0 present | PASS | Unique prefix from source B |
| Multi-path on client (2 paths) | PASS | FRR-Client has 2 paths for 192.168.10.0/24 |
| Distinct path_ids | PASS | 2 unique path IDs for shared prefix |
| 192.168.1.0/24 forwarded | PASS | Unique prefix advertised to client |
| 192.168.2.0/24 forwarded | PASS | Unique prefix advertised to client |
| Path via AS 65002 | PASS | AS_PATH differentiation correct |
| Path via AS 65003 | PASS | AS_PATH differentiation correct |

---

## M18 Test Procedures (Extended Next-Hop — RFC 8950)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m18-extnexthop-frr.clab.yml`

### Network Layout

```
M18 Extended Next-Hop (dual-stack):

  rustbgpd (AS 65001)               FRR (AS 65002)
  eth1: 10.0.0.1/24                 eth1: 10.0.0.2/24
  eth1: fd00::1/64                  eth1: fd00::2/64
       │                                 │
       └─────────── eth1 ────────────────┘
```

The session runs over IPv4 transport. rustbgpd has
`families = ["ipv4_unicast", "ipv6_unicast"]` and `local_ipv6_nexthop = "fd00::1"`,
so it advertises Extended Next-Hop for IPv4 unicast. FRR has
`capability extended-nexthop`, but FRR advertises the capability only on
sessions over IPv6 transport, so it is received and not negotiated. Negotiated
Extended Next-Hop is exercised against FRR by M53 (IPv6 link-local transport)
and against GoBGP by M107.

FRR advertises:
- IPv4: 192.168.1.0/24, 192.168.2.0/24
- IPv6: 2001:db8:1::/48

### Test 1: Session with Extended Next-Hop Capability

Verify the session reaches Established and FRR's
`neighborCapabilities.extendedNexthop` is exactly `received` with
`extendedNexthopFamililesByPeer.ipv4Unicast` (FRR's spelling) present: rustbgpd
advertised the capability for IPv4 unicast and FRR did not.

### Test 2: IPv4 Routes Received

Verify both IPv4 prefixes are received.

### Test 3: IPv6 Routes Received

Verify the IPv6 prefix is received via MP_REACH_NLRI.

### Test 4: Injected Route Reaches FRR

Inject 10.99.0.0/24 via gRPC `AddPath` and verify FRR receives it.

### Test 5: IPv4 Next Hop Without Negotiated Extended Next-Hop

Verify FRR's only next hop for the injected route is exactly IPv4 `10.0.0.1`.
Because FRR did not advertise the capability, rustbgpd must not send the
configured IPv6 next hop `fd00::1` for IPv4 NLRI.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m18-extnexthop-frr.sh
```

---

## M18 Extended Next-Hop FRR Test Results (2026-03-07, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m18-extnexthop-frr.sh` — **9 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment | PASS | Established on first attempt |
| Routes received (3/3) | PASS | All 3 routes in RIB |
| Session Established state | PASS | Via FRR neighbor JSON |
| Extended Next-Hop capability | PASS | Present in neighbor capabilities |
| IPv4 192.168.1.0 received | PASS | Standard IPv4 route |
| IPv4 192.168.2.0 received | PASS | Standard IPv4 route |
| IPv6 2001:db8:1:: received | PASS | Via MP_REACH_NLRI |
| Injected route reaches FRR | PASS | 10.99.0.0/24 via AddPath |
| Extended NH negotiation works | PASS | Route received with valid next-hop |

**Note (2026-09-22):** the two Extended Next-Hop rows above are not supported
by the driver as it stood on 2026-03-07. Both assertions reported PASS on
every branch, including when the capability was missing or the next hop was
IPv4. On an IPv4-transport session FRR does not advertise Extended Next-Hop,
so the capability was never negotiated in this lab. See the 2026-09-22 results
below for what the driver now asserts.

## M18 Extended Next-Hop FRR Test Results (2026-09-22, FRR 10.7.1)

Automated test: `bash tests/interop/scripts/test-m18-extnexthop-frr.sh` — **10 passed, 0 failed**
on a fresh deploy.

| Test | Result | Details |
|------|--------|---------|
| Extended Next-Hop capability advertised by rustbgpd | PASS | FRR `extendedNexthop` = `received`, `extendedNexthopFamililesByPeer.ipv4Unicast` present; not negotiated |
| IPv4 next hop without negotiation | PASS | FRR's only next hop for 10.99.0.0/24 is `ipv4` / `10.0.0.1` |
| Remaining rows | PASS | Session, 3 received routes, both IPv4 prefixes, IPv6 prefix, injected route |

Removing `ipv6_unicast` from rustbgpd's neighbor families (which stops it
advertising Extended Next-Hop) turns the capability row red (`extendedNexthop`
absent). Removing `capability extended-nexthop` from the FRR neighbor leaves
FRR's view unchanged (`received`), confirming FRR does not advertise it over
IPv4 transport.

---

## M20 Test Procedures (Private AS Removal)

### Prerequisites (in addition to M1)

- `grpcurl` installed on the host
- Topology deployed: `containerlab deploy -t tests/interop/m20-privateas-frr.clab.yml`

### Network Layout

```
M20 Private AS Removal (5-node):

  FRR-Source (AS 64512)  ──  rustbgpd (AS 65001)  ──  FRR-Remove  (AS 65002)
  private AS, advertises       │                       remove_private_as = "remove"
  192.168.1.0/24 [64512]       │
  192.168.2.0/24 [64512,64000] ├──  FRR-All     (AS 65003)
  (route-map prepend)          │    remove_private_as = "all"
                               │
                               └──  FRR-Replace (AS 65004)
                                    remove_private_as = "replace"
```

FRR-Source (AS 64512, private) advertises two prefixes:
- 192.168.1.0/24 with AS_PATH `[64512]` (all-private)
- 192.168.2.0/24 with AS_PATH `[64512, 64000]` (mixed — 64000 is public, prepended via route-map)

Three observer peers each use a different `remove_private_as` mode:
- **remove**: Strip private ASNs only when the ENTIRE original path is private.
- **all**: Strip all private ASNs unconditionally.
- **replace**: Replace each private ASN with the local ASN (65001).

### Expected AS_PATHs (after rustbgpd prepends its own AS 65001)

| Prefix | Loc-RIB | remove outbound | all outbound | replace outbound |
|--------|---------|-----------------|--------------|------------------|
| 192.168.1.0/24 | `[64512]` | `[65001]` | `[65001]` | `[65001, 65001]` |
| 192.168.2.0/24 | `[64512, 64000]` | `[65001, 64512, 64000]` | `[65001, 64000]` | `[65001, 65001, 64000]` |

Note: The public ASN in the mixed path must NOT be in the 64512-65534 or
4200000000-4294967294 ranges (RFC 6996 private ASN ranges). The test uses
64000 which is below the private range threshold.

### Test 1: Source Routes Received

Verify both prefixes arrive in rustbgpd's Adj-RIB-In.

### Test 2: Remove Mode

Verify 192.168.1.0/24 has private ASNs removed (all-private path) and
192.168.2.0/24 retains private ASN 64512 (mixed path, not stripped in "remove" mode).

### Test 3: All Mode

Verify both prefixes have all private ASNs stripped. Public ASN 64000 preserved.

### Test 4: Replace Mode

Verify private ASNs are replaced with the local ASN (65001). Public ASN preserved.

### Automated Test Script

```sh
bash tests/interop/scripts/test-m20-privateas-frr.sh
```

---

## M20 Private AS Removal FRR Test Results (2026-03-07, FRR 10.3.1)

Automated test: `bash tests/interop/scripts/test-m20-privateas-frr.sh` — **22 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session establishment (Source) | PASS | Established |
| Session establishment (Remove) | PASS | Established |
| Session establishment (All) | PASS | Established |
| Session establishment (Replace) | PASS | Established |
| Routes in RIB (2/2) | PASS | Both prefixes from source |
| Observer routes (Remove) | PASS | 2 routes received |
| Observer routes (All) | PASS | 2 routes received |
| Observer routes (Replace) | PASS | 2 routes received |
| Source: 192.168.1.0 present | PASS | All-private path |
| Source: 192.168.2.0 present | PASS | Mixed path |
| Remove: 192.168.1.0 AS_PATH=[65001] | PASS | Private ASN removed |
| Remove: 192.168.2.0 private preserved | PASS | Mixed path, not all-private |
| Remove: 192.168.2.0 public 64000 present | PASS | Public ASN preserved |
| All: 192.168.1.0 AS_PATH=[65001] | PASS | Private stripped |
| All: 192.168.2.0 private removed | PASS | 64512 stripped |
| All: 192.168.2.0 public 64000 preserved | PASS | Public ASN kept |
| All: 192.168.2.0 local ASN prepended | PASS | 65001 present |
| Replace: 192.168.1.0 2× 65001 | PASS | 1 replaced + 1 prepended |
| Replace: 192.168.1.0 no 64512 | PASS | Private ASN replaced |
| Replace: 192.168.2.0 2× 65001 | PASS | 1 replaced + 1 prepended |
| Replace: 192.168.2.0 public 64000 preserved | PASS | Public ASN kept |
| Replace: 192.168.2.0 no 64512 | PASS | Private ASN replaced |

---

## Troubleshooting

- **Docker network overlap:** Containerlab's default management network
  (172.20.20.0/24) can conflict with other Docker networks. Stop conflicting
  containers or use `containerlab deploy --reconfigure`.
- **FRR bgpd won't peer:** Ensure `-f /etc/frr/frr.conf` is passed when
  restarting bgpd manually. Without it, bgpd starts with no config.
- **No auto-reconnect:** If rustbgpd session stays in Idle after a peer
  failure, verify `stop_requested` isn't set. A stop or shutdown command, BFD
  Down, a purge reset, a collision dump and a max-prefix shutdown set it.
- **Large Docker build context:** Build with BuildKit. Only BuildKit reads
  `Dockerfile.dockerignore`, which limits the context to the build inputs.
- **BIRD "Cannot create control socket":** Run `mkdir -p /run/bird` inside the
  container before starting bird. The Debian package expects this directory.
- **FRR "incorrect first AS" with route server:** FRR 10.x enables
  `enforce-first-as` by default. For transparent route server setups where
  the AS_PATH doesn't start with the route server's ASN, you must add
  `no neighbor X.X.X.X enforce-first-as` per-neighbor in each FRR client
  config. The global `no bgp enforce-first-as` is insufficient in FRR 10.3.1.
- **Route server routes "0 accepted prefixes":** If FRR shows `PfxRcd=0` but
  rustbgpd reports routes sent, check `enforce-first-as` (above) and also
  verify cross-subnet next-hop reachability — preserved next-hops on different
  subnets need static routes through the route server.
- **BIRD shows "Active / Connection refused":** BIRD is active-opening toward
  rustbgpd's `listen_port`. rustbgpd binds a dual-stack listener at startup
  and exits 1 if neither address family binds, so a brief refusal window
  before rustbgpd finishes starting is normal but a persistent refusal is a
  real failure: the daemon is down or the bind failed. Check the startup log
  for `failed to bind BGP listener on either address family`, then run
  `rbgp doctor` — the usual causes are the port already being in use or a
  missing `CAP_NET_BIND_SERVICE`.

---

## M21 Test Results (2026-03-15, FRR 10.3.1 + StayRTR v0.6.2)

RPKI origin validation via RTR cache. Surfaced an RTR v2→v1 version-
negotiation race in StayRTR/GoRTR (server disconnects without sending the
RFC 8210 §10 Error Report on unsupported protocol version); rustbgpd's
RTR client falls back to v1 on connection close, and the upstream race
was fixed in [bgp/stayrtr#167](https://github.com/bgp/stayrtr/pull/167).

| Test | Result | Details |
|------|--------|---------|
| gRPC endpoint ready | PASS | First attempt |
| BGP session established | PASS | First attempt |
| RPKI validation states populated | PASS | First attempt |
| StayRTR container running | PASS | Management network reachable |
| RPKI metrics present | PASS | Prometheus output includes rpki counters |
| 192.168.1.0/24 = Valid | PASS | VRP covers AS 65002, max /24 |
| 192.168.2.0/24 = Invalid | PASS | VRP says AS 65099, origin is AS 65002 |
| 10.10.0.0/16 = NotFound | PASS | No VRP covers this prefix |
| Valid route in best routes | PASS | validation_state=valid in Loc-RIB |
| Invalid route in best routes | PASS | validation_state=invalid (only candidate) |
| Health shows 3 routes | PASS | totalRoutes >= 3 |
| **Total** | **12/12** | |

---

## M22 Test Results (2026-04-30, FRR 10.3.1)

FlowSpec injection via gRPC → distribution to FRR → withdrawal
propagation. Rewritten in v0.12.2 to use **direct convergence
signals** (`show bgp ipv4 flowspec json` parsed with `jq` for state
queries; `show bgp summary json` for `connectionsDropped` flap
detection) after a session-tearing wire-level bug (rejected
RFC-compliant FlowSpec `NEXT_HOP=0.0.0.0`) hid behind a slow text-
display path. Per-step `assert_no_flap` surfaces any session reset
at the operation that caused it instead of letting an eventual
re-establish mask the failure.

| Test | Result | Details |
|------|--------|---------|
| gRPC endpoint ready | PASS | First attempt |
| BGP session established | PASS | Initial Established + initial `connectionsDropped` snapshot captured for flap-detection baseline |
| FlowSpec capability negotiated | PASS | AFI 1 / SAFI 133 visible in `show bgp neighbors` output |
| Rule 1 in rustbgpd Loc-RIB | PASS | gRPC `ListFlowSpecRoutes`: dest=192.168.1.0/24, proto==6, dst-port==80, action=drop |
| Session no flap after rule 1 inject | PASS | `connectionsDropped` unchanged |
| FRR received rule 1 | PASS | `show bgp ipv4 flowspec json` totalRoutes ≥ 1 with `192.168.1.0/24` substring in routes-map keys (~30 s window) |
| Both rules in rustbgpd Loc-RIB | PASS | gRPC: count == 2 |
| Session no flap after rule 2 inject | PASS | `connectionsDropped` unchanged |
| FRR received both rules | PASS | totalRoutes ≥ 2 with both prefixes in routes-map (~30 s window) |
| Rule 1 withdrawn from rustbgpd | PASS | gRPC `DeleteFlowSpec` succeeds; Loc-RIB shows count == 1 |
| Session no flap after withdraw | PASS | `connectionsDropped` unchanged |
| Post-withdrawal convergence | PASS | rule 1 absent + rule 2 present + totalRoutes == 1 in single converged check (~30 s window) |
| **Total** | **12/12** | |

---

## M23 Test Results (2026-03-15, GoBGP 4.3.0)

Bidirectional route exchange with GoBGP. Custom Docker image with iproute2.

| Test | Result | Details |
|------|--------|---------|
| gRPC endpoint ready | PASS | First attempt |
| BGP session established | PASS | First attempt |
| rustbgpd received 3 routes | PASS | 192.168.1.0, 192.168.2.0, 10.10.0.0 from GoBGP |
| Prefix 192.168.1.0 present | PASS | |
| Prefix 192.168.2.0 present | PASS | |
| Prefix 10.10.0.0 present | PASS | |
| AS_PATH contains 65002 | PASS | GoBGP's ASN in path |
| NEXT_HOP = 10.0.0.2 | PASS | GoBGP's address |
| GoBGP received 203.0.113.0/24 | PASS | rustbgpd → GoBGP via gRPC injection |
| 192.168.2.0/24 withdrawn | PASS | GoBGP withdrawal propagated to rustbgpd |
| 192.168.1.0/24 still present | PASS | Survived withdrawal of sibling |
| GoBGP no longer has 203.0.113.0/24 | PASS | rustbgpd withdrawal propagated to GoBGP |
| **Total** | **12/12** | |

---

## M24 Test Results (2026-03-15, FRR 10.3.1 + Python BMP receiver)

BMP collector integration. Python TCP receiver validates RFC 7854 message
types and ordering.

| Test | Result | Details |
|------|--------|---------|
| gRPC endpoint ready | PASS | First attempt |
| BGP session established | PASS | First attempt |
| BMP Initiation received | PASS | First message from rustbgpd |
| BMP PeerUp received | PASS | After FRR session establishes |
| BMP RouteMonitoring received | PASS | count=2 (one per FRR prefix) |
| Initiation before PeerUp | PASS | Correct RFC 7854 ordering |
| Message summary | PASS | 4 total: 1 Initiation + 1 PeerUp + 2 RouteMonitoring |
| **Total** | **7/7** | |

---

## M25 Test Results (2026-08-08, FRR 10.3.1)

TCP MD5 authentication (RFC 2385) and GTSM / TTL security (RFC 5082)
with three separate FRR peers. FRR-A and FRR-B cover active-open MD5 and
GTSM separately. FRR-C is the only side that can active-open its IPv6 session;
rustbgpd has no static neighbor for it and must accept it from a dynamic range
whose peer group requires both MD5 and GTSM.

| Test | Result | Details |
|------|--------|---------|
| gRPC endpoint ready | PASS | First attempt |
| MD5 session established | PASS | password "interop-secret-m25" on both sides |
| Route received over MD5 session | PASS | 192.168.1.0/24 from FRR-A |
| GTSM session established | PASS | ttl-security hops 1 on FRR-B |
| Route received over GTSM session | PASS | 172.16.0.0/16 from FRR-B |
| IPv6 dynamic MD5+GTSM session established | PASS | FRR-C active-open to `2001:db8:25::1`; no static rustbgpd neighbor |
| IPv6 dynamic route received | PASS | 2001:db8:2500::/48 from FRR-C |
| Dynamic child provenance | PASS | `isDynamic=true`, peer group `ipv6-dynamic-auth` |
| Dynamic range inventory | PASS | `2001:db8:25::/64`, remote AS 65004 |
| All peers active | PASS | activePeers=3 |
| Routes from all peers | PASS | totalRoutes=3 |
| Wrong IPv6 MD5 rejected | PASS | Session stays down for a 10-second reconnect window |
| IPv6 MD5 restore established | PASS | Correct password restores the dynamic session |
| IPv6 MD5 restore route | PASS | 2001:db8:2500::/48 returns |
| Missing IPv6 GTSM rejected | PASS | Removing FRR TTL security leaves hop limit below rustbgpd's strict 255 minimum |
| IPv6 GTSM restore established | PASS | `ttl-security hops 1` restores the dynamic session |
| IPv6 GTSM restore route | PASS | 2001:db8:2500::/48 returns |
| **Total** | **17/17** | |

---

## M26 Test Results (2026-07-19, FRR 10.3.1)

Cease subcode compatibility and shutdown-only recovery. FRR first advertises
exactly two prefixes so the session must establish at the configured bound;
the harness then injects a third prefix and rustbgpd sends Cease/1 (Max
Prefixes) and latches the peer down.

| Test | Result | Details |
|------|--------|---------|
| gRPC endpoint ready | PASS | First attempt |
| Session established at bound | PASS | FRR Established; rustbgpd reports exactly 2 received prefixes |
| FRR received Cease NOTIFICATION | PASS | Exact "Cease/Maximum Number of Prefixes Reached" reason |
| max_prefix_exceeded metric | PASS | `bgp_max_prefix_exceeded_total=1` after first breach |
| Manager latch reason | PASS | `last_error` contains the actionable max-prefix reason |
| Automatic retry suppressed | PASS | Still down after 12 s (> two configured 5 s retry intervals); counter unchanged |
| Enable while over limit | PASS | Three-prefix replay increments the counter and restores the latch |
| Route removal alone | PASS | Still down after 12 s; latch reason and counter unchanged |
| Explicit recovery | PASS | After removal + Enable, Established with exactly 2 received prefixes |
| FRR still operational | PASS | vtysh responds after Cease |
| **Total** | **10/10** | |

---

## New-cell receipts (2026-09-22, FRR 10.7.1, GoBGP 4.8.0)

Cells added after the dated receipts above. Their results are recorded here
rather than folded into the historical tables, which describe what a specific
older run on a specific release produced.

### M26 Test 7b — administrative reset notification and backoff

`rbgp`-equivalent `ResetNeighbor` with the RFC 9003 Shutdown Communication
`planned maintenance`. Run against FRR 10.7.1 with the whole M26 driver:
**54 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Session established before reset | PASS | Established |
| FRR received NOTIFICATION 06/04 | PASS | `lastErrorCodeSubcode = 0604` (Cease/Administrative Reset) |
| FRR recorded the notification reason | PASS | `lastNotificationReason = "Cease/Administrative Reset"` |
| FRR recorded the RFC 9003 text | PASS | `lastShutdownDescription = "planned maintenance"` |
| Session dropped then recovered | PASS | Idle after the reset, Established again after backoff |

### M13 Test 7 — plain eBGP export strips non-transitive Extended Communities

Injects `10.99.0.0/24` carrying both `0x0002_FDE9_0000_002A` (RT:65001:42,
transitive) and `0x4300_0000_0000_0002` (RFC 8097 origin validation state,
non-transitive). Driver: **21 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| rustbgpd Loc-RIB retains both communities | PASS | Both values present before export |
| FRR-B receives the transitive community | PASS | `RT:65001:42` |
| FRR-B receives nothing else | PASS | Exact set is `RT:65001:42` |

**Red proof.** Setting `send_non_transitive_extended_communities = true` on the
FRR-B neighbor makes the exact-set assertion fail with FRR reporting
`RT:65001:42 OVS:invalid`, so the cell distinguishes a stripped community from a
preserved one rather than passing either way.

### M107 sibling — RFC 8950 suppression to a non-ENHE receiver

`tests/interop/m107-rs-rfc8950-non-enhe.clab.yml`: two ENHE-capable GoBGP
members and one non-ENHE FRR member on one IPv6 peering LAN. Driver:
**19 passed, 0 failed.**

| Test | Result | Details |
|------|--------|---------|
| Capable member receives the IPv4 route | PASS | `198.51.100.0/24` with next hop `2001:db8:107::11` |
| Non-ENHE member is suppressed | PASS | `paths = 0` (RFC 8950), session stays up |
| Non-ENHE member still receives IPv6 | PASS | `2001:db8:1::/48` unaffected |
| Capability enabled restores the route | PASS | After negotiation, next hop preserved verbatim |

---

## M34 Test Procedures (SIGHUP policy soft-reset auto-fire)

Check that an import policy edit removes the newly denied prefix from
the accepted routes without interrupting the session or removing the
other prefixes from that peer.

**Topology:** `tests/interop/m34-policy-soft-reset-frr.clab.yml` —
single-peer plain BGP, FRR advertises three prefixes
(192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16). rustbgpd starts with
a permit-all named policy attached as the global import chain. No
kernel features required.

**Sequence:**

1. Wait for the rustbgpd↔FRR session to reach Established and all
   three FRR-originated prefixes to appear in `ListReceivedRoutes`.
2. Call rustbgpd's `GetNeighborState` for `10.0.0.2`. Record `flapCount`
   (zero if omitted) and `uptimeSeconds`, which must be positive.
   FRR's establishment epoch can vary by a second due to rounding.
3. Replace the running config with a deny variant (same chain,
   same `[[neighbors]]`, but the named policy gains a deny rule
   for 192.168.1.0/24) by copying `config.deny.toml` over `config.toml`
   inside the container, then send SIGHUP to the daemon.
4. Wait 6 s for reload and re-import.
5. Repeat `GetNeighborState`. Require an unchanged `flapCount` and
   `uptimeSeconds` at least as high as before. Check `ListReceivedRoutes`:
   192.168.1.0/24 must be absent and both other prefixes present.

CI-gated alongside M29 / M30 (`.github/workflows/interop.yml`).

## M34 Test Results (2026-04-30, FRR 10.3.1)

| Test | Result | Details |
|------|--------|---------|
| Session reached Established | PASS | FRR side reports Established |
| All 3 prefixes in RIB | PASS | 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16 |
| Pre-SIGHUP epoch captured | PASS | `bgpTimerUpEstablishedEpoch` from FRR |
| Config swap + SIGHUP delivered | PASS | docker cp, then `kill -HUP $pid` |
| Session stayed Established | PASS | post-SIGHUP epoch matches pre-SIGHUP |
| 192.168.1.0/24 dropped | PASS | auto Route Refresh re-imported under deny rule |
| 192.168.2.0/24 still present | PASS | not matched by deny rule |
| 10.10.0.0/16 still present | PASS | not matched by deny rule |
| **Total** | **8/8** | |

---

## Missing Interop Coverage

Tracked gaps where code and unit tests exist but real-system interop validation
is missing. Prioritized by risk.

### P0 — High value, should validate before stable release

| Gap | What exists today | What's missing |
|-----|-------------------|----------------|
| ~~**RPKI/RTR cache**~~ | ~~Done (M21)~~ | ~~StayRTR interop validated: RTR session, v2→v1 fallback, VRP delivery, origin validation (Valid/Invalid/NotFound). Underlying server-side race fixed upstream in [bgp/stayrtr#167](https://github.com/bgp/stayrtr/pull/167).~~ |
| ~~**ASPA/RTR v2 cache**~~ | ~~Done (M27)~~ | ~~Python RTR v2 mock server interop validated: v2 negotiation, ASPA record delivery, validation states (valid/invalid/unknown), best-path preference (step 0.7), ROA+ASPA coexistence.~~ |
| ~~**FlowSpec peer**~~ | ~~Done (M22)~~ | ~~FRR interop validated: gRPC injection, eBGP distribution, withdrawal propagation. FRR receives but cannot originate.~~ |

### P1 — Important for broader adoption

| Gap | What exists today | What's missing |
|-----|-------------------|----------------|
| ~~**GoBGP as peer**~~ | ~~Done (M23)~~ | ~~GoBGP 4.3.0 interop validated: session, bidirectional route exchange, attributes, withdrawal.~~ |
| ~~**BMP collector**~~ | ~~Done (M24)~~ | ~~Python BMP receiver validates Initiation, PeerUp, RouteMonitoring messages and ordering.~~ |
| ~~**TCP MD5 / GTSM**~~ | ~~Done (M25)~~ | ~~Two-peer scenario: MD5-authenticated session + GTSM-secured session, routes exchanged over both.~~ |
| ~~**Cease subcode compat**~~ | ~~Done (M26)~~ | ~~FRR accepts Cease/1 (Max Prefixes) cleanly. Table updated. BIRD/GoBGP still TBD.~~ |

### Experimental Paths-Limit validation

M89 is the bounded real-FRR receipt for the shipped experimental extension:
IANA-assigned capability 76 from the active IDR WG draft
`draft-ietf-idr-addpath-paths-limit-01`; rustbgpd implements the capability
and tuple format, not the draft's new Cease subcode. It deliberately remains separate
from M17's stable RFC 7911 receipt and outside the v1 contract.

Three digest-pinned FRR 10.3.1 source ASes each advertise the same IPv4 and
IPv6 prefix over IPv4 sessions to a rustbgpd route server. Before inspecting
limits, the driver proves exactly three rustbgpd Adj-RIB-In candidates per
family with the exact peer/AS mapping. A fourth real FRR node advertises
`addpath-rx-paths-limit 2` for IPv4 and `3` for IPv6 while rustbgpd configures
`send_max = 4` and advertises receive preference 7. Typed FRR capability JSON
must report 2/7 and 3/7; rustbgpd must report configured, advertised, received,
and effective values exactly. Adj-RIB-Out and the independent FRR RIB must then
contain exactly 2/3 paths with nonzero unique Add-Path receive IDs and the
expected source-AS membership. All four sessions are rechecked at the end.

The driver uses one aggregate session deadline and one aggregate proof deadline;
there are no fixed settling sleeps or permissive count comparisons. Its two
load-bearing proofs are production mutations in `crates/fsm/src/negotiation.rs`:
bypassing the family lookup makes the exact IPv4 count 3 instead of 2, while
forcing every lookup through IPv4 makes the exact IPv6 count 2 instead of 3.
Each mutation makes M89 red; the production file is restored before the final
green run.

```bash
containerlab deploy -t tests/interop/m89-paths-limit-frr.clab.yml
bash tests/interop/scripts/test-m89-paths-limit-frr.sh
containerlab destroy -t tests/interop/m89-paths-limit-frr.clab.yml --cleanup
```

### P1.5 — EVPN Route Reflector validation depth

| Gap | What exists today | What's missing |
|-----|-------------------|----------------|
| **EVPN capability + session** | Done (M29) — L2VPN/EVPN capability negotiated with FRR 10.7.1, session Established, `ListBestEvpnRoutes` RPC well-formed. | — |
| **EVPN Type 2 MAC reflection** | Done (M30). Real FRR 10.7.1 VTEPs with kernel VXLAN + bridge per VTEP; MAC injected via `bridge fdb add` on VTEP-A propagates through rustbgpd RR to VTEP-B; assertions cover ORIGINATOR_ID + CLUSTER_LIST (RFC 4456), next-hop preservation, VXLAN encap community, and withdrawal path. | — |
| **EVPN Type 1 + Type 4 multi-homing reflection** | Done (M32). 4-node containerlab harness: two FRR VTEPs share an ESI on a bond ES interface (same `evpn mh es-id` + `es-sys-mac`); rustbgpd RR reflects both VTEPs' Type 4 ES + Type 1 EAD-per-EVI routes to a third observing VTEP unchanged with correct RFC 4456 attributes (ORIGINATOR_ID + CLUSTER_LIST). The RR does not run DF election — VTEPs do — and the harness asserts the observer receives the inputs DF election needs. | — |
| **EVPN MAC mobility end-to-end** | Done (M31). 4-node containerlab harness validates: MAC move from VTEP-A → VTEP-C flips VTEP-B's best path and increments the MAC Mobility sequence on the reflected Type 2; sticky MAC on VTEP-A is not displaced by non-sticky takeover from VTEP-C (RFC 7432 §7.7). | — |
| **EVPN GR / LLGR stale** | Wired end-to-end (RFC 4724 + RFC 9494, graceful restart / LLGR). `mark_stale_evpn` / `promote_to_llgr_stale_evpn` / EoR clear paths validated by 13 unit + integration tests covering stale marking, LLGR promotion with `LLGR_STALE` community injection via `Arc::make_mut`, peer-originated community preservation, `NO_LLGR` drop on promotion, GR / LLGR timer sweep, and ERR `refresh_stale_evpn` tracking, plus CI qualification M122 (`tests/interop/m122-evpn-gr-rr-gobgp.clab.yml`, GoBGP 4.13.0 ×4) covering live EVPN Types 1–5 RR GR helper, EoR sweep, LLGR promotion (`LLGR_STALE`, `NO_EXPORT`, `LOCAL_PREF` 0), and expiry. | Live FRR VTEP flap against a rustbgpd RR with tcpdump capture of the reflected `LLGR_STALE` community during the restart window — unit, integration, and GoBGP RR interop depth are in place, and the FRR VTEP lab capture is the piece still tracked as a follow-up. |
| **EVPN scale** | Done (M33). 50,000 Type 2 routes reflected from two originating peers to a third observer + 60 s of 1000/sec withdraw + re-advertise churn; initial convergence < 60 s, post-churn count within ±tester batch (40 routes) of 50,000, ≥½·`CHURN_RATE`·`CHURN_DURATION` withdrawal events observed (proves churn fired), tester peers stay Established without flaps, gRPC `GetHealth` / `ListBestEvpnRoutes` stay responsive. Load generator is the in-tree `bench/evpn-load` crate built on `rustbgpd-wire` — no third-party daemon in the measurement path. | — |
| **EVPN controller injection** | Done (controller injection, 2026-04-24). `InjectionService::AddEvpnRoute` / `DeleteEvpnRoute` cover Type 2 MAC/IP, Type 3 IMET, and Type 5 IP Prefix (RFC 9136, shipped v0.25.0, hosted-CI receipt M45), with display-form RD parsing (`65000:100`, `10.0.0.1:100`, `4200000000:100`); injected routes flow through the same reflection pipeline as iBGP-learned ones. CLI: `rbgp evpn add-mac-ip / add-imet / add-ip-prefix / delete-mac-ip / delete-imet / delete-ip-prefix`. | Native Type 1/4 multi-homing origination ships through `[[ethernet_segments]]`; controller injection for those route types is not exposed. |

### P1.5 — EVPN VTEP-mode validation depth

| Gap | What exists today | What's missing |
|-----|-------------------|----------------|
| **VTEP FDB program (Linux FDB reconciler)** | Done (M36). rustbgpd-as-VTEP + FRR-as-originator; received Type 2 routes land both the bridge-master `extern_learn` row and the `self`/`dst` row, foreign-static entries survive, withdraw cleans up. Pairs with the privileged netns test gated on `EVPN_LINUX_NETNS=1`. | Hosted `kernel-dataplane` CI now covers the M36 containerlab smoke. |
| **VTEP local MAC origination (Type-2 + Type-3 IMET)** | Done (M37). rustbgpd-as-originator + FRR-as-consumer; `bridge fdb add` triggers Type 2 origination, `bridge fdb del` triggers withdrawal, daemon shutdown drains Type 3 IMET before peer down. | Hosted `kernel-dataplane` CI covers the M37 smoke. The M37 24 h MAC-churn soak completed and is archived at `docs/soaks/soak-m37-local-origination-churn-24h.md` plus `docs/artifacts/soak/m37-local-origination-20260518T015056Z/`, confirming the originator retention model plateaus under sustained churn. |
| **VTEP MAC-with-IP origination** | Done (M37+IP). FRR-style replace model: at most one of MAC-only / MAC+IP advertising for a MAC at any time. Operator prerequisite: `neigh_suppress on` per VXLAN port. | Hosted `kernel-dataplane` CI now covers the M37+IP smoke. |
| **VTEP Type 5 origination + import (symmetric IRB / L3VNI)** | Pure-logic helpers landed in v0.18.0 (`ip_vrf::origination` / `ip_vrf::projection`); `[[evpn_ip_vrfs]]` config, readiness probe, the `probe_ip_vrfs` plumbing through `DataplaneIntent`, and the operator-visibility surface (`DataplaneReport.ip_vrf_status` rows + `EvpnService.ListIpVrfs` / `GetIpVrf` gRPC + `rbgp evpn vrfs [NAME]` CLI) are in place. The daemon-side origination (#77) wires the per-IP-VRF kernel-route dump on every reconcile pass + conservative classifier, watch channel publication, L3 originator task with a level-triggered diff loop that gates on readiness, `IpVrfState.originated_routes_count` surfaced via gRPC/CLI. The dataplane-side import (#78) wires: best-path subscription, `project_ip_prefix_routes()` driving a transactional L3 ownership model with value-aware drift detection (kernel route + L3 neighbor + L3VXLAN FDB programmed atomically in a four-phase route-remove → resolution-add → route-add → resolution-remove ordering), foreign-state preservation, Router MAC conflict detection, and `IpVrfState.installed_routes_count` surfaced via gRPC/CLI. Two privileged netns tests at `crates/evpn-linux/tests/netns_l3_install.rs` (gated on `EVPN_LINUX_NETNS=1`) validate the kernel programming end-to-end against Linux 6.17, including foreign-preservation across an install/withdraw cycle. M30b validates Type 5 *receive* against FRR (manual-only, never wired into a hosted job). M39 covers the bidirectional smoke and now runs in the hosted kernel-dataplane workflow. | Earlier M30b remains manual only; the historical vrf-module blocker is solved by `linux-modules-extra` in the `kernel-dataplane` workflow, so hosting it would be possible but is redundant with M39, which is CI-gated on the hosted kernel-dataplane runner. |
| **EVPN DF election (multi-homing)** | Done (M38 default-modulo, M69 FRR preference-DF, RFC 9785 preference-DF + single-active unit coverage). Two-PE rustbgpd Ethernet Segment exercises RFC 7432 §8.5 default-modulo carving (M38) with unanimous-or-default algorithm negotiation; `evpn_df_role` Prometheus gauge + `evpn_df_role_changes_total` counter; reflected Type 4 ES carries ES-Import RT extcomm and Type 1 EAD-per-ES carries ESI Label extcomm (BUM-flood-suppression prep). Byte-exact HRW conformance is locked by a known-answer unit test plus `hrw_m46_interop_premise_pins_winner` (a vector where the HRW winner differs from the modulo winner), RFC 9785 Highest-/Lowest-Preference election is covered by pure election + Type 4 DF Election extcomm tests, and M69 proves FRR's `evpn mh es-df-pref` Type 4 signal elects the FRR side cross-vendor when modulo would pick rustbgpd. M123 qualifies RFC 9785 Don't-Preempt recovery and reference withdrawal against SR Linux 25.10.1. The former single-stack M46/M49 rustbgpd×2 smokes are retired in favor of those unit pins plus M38's shared promotion coverage. The single-active ESI Label flag and receiver-side suppression of all-active alias ECMP for remote single-active reachability are unit-tested. | Cross-vendor HRW interop is not available (FRR implements RFC 9785 preference-DF, not HRW). `evpn_bum_filter_kernel` continues to cover the BUM-suppression kernel primitive on every PR. |
| **EVPN BUM-enforcement (BUM-flood suppression + DF election)** | Kernel primitive validated on every PR via the Docker harness at `crates/evpn-linux/tests/docker/` (`evpn_bum_filter_kernel` job). Enabled by default since v0.23.0 after the Gate 8b 24 h MAC-churn soak and M37 24 h local-origination soak both passed. The Gate 8b BUM-state soak, 1 h MAC-churn dry run, and 24 h MAC-churn gate are archived under `docs/soaks/soak-gate8b-*.md` plus `docs/artifacts/soak/`. | — |
