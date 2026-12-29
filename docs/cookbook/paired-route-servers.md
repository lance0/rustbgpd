# Paired route servers — staggered updates and maintenance windows

> **Document class: CURRENT.**

Operate a resilient pair of IXP route servers.

**When this is you:** Your exchange runs or should run two route servers.
Every member peers with both, and you want the operational discipline
that makes the pair actually redundant: independent instances,
staggered config rollout, a mechanical inter-RS consistency check, and a
drain flow for maintenance.

## Why two, and why members peer with both

A route server is a single point of failure for multilateral peering:
when it goes down, members lose every route learned through it. The
standard remedy is two route servers on separate hosts (ideally
separate power/switch domains), with every member holding a session to
each. Both carry the same policy and advertise the same routes, so a
member losing RS1 converges onto identical paths already learned from
RS2 — the fabric forwards through the same next hops throughout
(RFC 7947 transparency: the route server is not in the data path).
Redundancy only holds if members actually configure both sessions;
make dual sessions part of member onboarding, not an option.

## Independence rules

- **Two instances, two hosts, zero shared runtime state.** The
  instances never talk to each other; consistency comes from feeding
  both the same policy inputs, not from synchronization.
- **If a small deployment must share one host, bind distinct endpoints.** Set
  `[global].listen_addresses` to one local address per enabled family on each
  instance. The same addresses source active opens, so the instances do not
  collide on TCP/179. Every served family needs distinct addresses on both
  instances; do not mix wildcard and exact mode on the same port. Addresses
  must already exist locally because there is no freebind or fallback. This is
  a restart-required endpoint choice, not
  per-neighbor source selection; separate hosts remain the resilient design.
- **One policy source, two renders.** With the
  [IXP filter pipeline](ixp-filter-pipeline.md), both route servers
  render from the same arouteserver `general.yml` / `clients.yml` —
  run the render per host (or distribute one render's output), and
  keep each host's `rustbgpd --check --strict` gate local so a corrupt
  copy cannot pass.
- **Distinct `router_id`s**, same ASN, same member ACLs. Members see
  two ordinary sessions to one route-server AS.
- **Independent RPKI feeds.** Point each instance at the RTR
  cache set directly ([`[rpki]`](../reference/configuration.md#rpki) takes
  multiple `cache_servers`); do not proxy one instance's view through
  the other's host.

## Staggered config updates

Never reload both route servers in the same step — the second instance
is your rollback while the first proves the change. Per update:

1. **Validate everywhere first:** `rustbgpd --check --strict` on the
   candidate config on both hosts (exit 0 or stop), and check the
   [reload matrix](../reference/reload-matrix.md) for whether any touched field
   is restart-required.
2. **Reload RS1 only** (SIGHUP). Parse, validation, or dataset load failures
   and rejected family combinations leave runtime untouched. Member, policy,
   and dataset changes, including a member joining or leaving, take the
   generation route: a later failure restores RS1's prior generation and
   rejects the reload, including for a member with `md5_password` or
   `ttl_security`. Only the sequential route (for example a TCP-AO rotation,
   or a changed password or GTSM setting on a member that stays) can halt
   with known partial
   changes. `rustbgpd --diff` prints the route as `SIGHUP reload route`;
   inspect the reload result and effective configuration before proceeding
   ([SIGHUP reload routes](../reference/reload-matrix.md#sighup-reload-routes)).
3. **Verify RS1:** sessions established (`rbgp summary`), spot-check a
   member's view (`rbgp rib sent <member>`), no alert movement.
4. **Soak** for an operator-chosen window (long enough for a full
   member announcement cycle and your monitoring interval).
5. **Reload RS2**, re-verify, then run the consistency check below.

The same stagger applies to daemon upgrades, with the
[maintenance drain](#maintenance-window-flow) around each restart.

To check the rollout, run `rbgp config diff candidate.toml` on each host
against its own render from the same revision. Expect exit 0 on both after
the rollout. Exit 1 names differences; exit 2 means the comparison failed.
See [how to check both hosts](rr-pair-day2.md#check-both-reflectors-against-one-policy-source).

Equal record counts in `rbgp rpki caches` do not mean equal validation
inputs. Run `rbgp -j rpki validate 203.0.113.0/24 64513` on both hosts
with the affected prefix and origin ASN. Compare the result and covering
records. If import policy rejected the route, check
`rbgp rib received 192.0.2.12 --rejected` with rejection retention enabled.
Otherwise compare `validation_state` in `rbgp -j rib --prefix 203.0.113.0/24 --explain`
before checking exports below.

## Inter-RS consistency: `rbgp diff advertised`

Two independently rendered route servers can drift — a stale render on
one host, a reload that never happened, a member session down on one
side. The check is mechanical and fail-closed
([`docs/how-to/ribdiff.md`](../how-to/ribdiff.md)): snapshot what RS2 advertises,
compare RS1's live Adj-RIB-Out against it, gate on the exit code.

Capture RS2's advertised view from its own BMP feed — wire-true,
including attributes no CLI view renders. Enable the RFC 8671
post-policy stream on RS2 (restart-required, so make it part of the
standing config rather than a per-check toggle; see
[`[bmp]`](../reference/configuration.md#bmp)):

```toml
[[bmp.collectors]]
address = "192.0.2.100:11019"          # your capture/collector host
monitor = ["rib_out_post"]
```

The capture has to contain a complete Adj-RIB-Out boundary for each member.
RS2 sends an automatic initial dump when the member's session establishes.
A collector that connects later gets the Peer Ups and live updates only
(`rib_out_post` has no automatic reconnect dump), and `from-bmp` refuses
such a capture (exit 2, `End-of-RIB not seen`) rather than emit an incomplete
peer. `rbgp neighbor <member> refresh-out` reports scheduling and re-sends
routes without an End-of-RIB. A member's own ROUTE-REFRESH is answered
with an End-of-RIB-Refresh marker instead when it negotiated enhanced
route refresh (FRR 10.7.1 does) — a ROUTE-REFRESH message, which BMP route
monitoring never carries.

For automatic capture, start the listener before RS2's member sessions
establish — before RS2 starts (in practice its maintenance-window restart)
or before its member sessions are cleared — and leave it running. Live
updates fold into the same capture. After a dropped BMP connection, a new
capture needs another complete boundary from establishment or the explicit
outbound replay below. Reconnect does not automatically reconstruct the prior
`rib_out_post` stream.

```bash
# Terminal 1: start before RS2's member sessions come up; leave running.
nc -l 11019 > rs2-adjout.bmp
```

A late collector can instead use the experimental
[`replay-out` operation](../reference/api.md#replay-one-peers-unicast-routes-with-terminal-eors)
on RS2, one member at a time, after this outbound-only collector connects:
`rbgp neighbor <member> replay-out`. Each selected session must be Established,
negotiate only IPv4/IPv6 unicast with at least one family, and have an IP
address unique among managed peers. Replay resets that collector's cached
peer inventory and reannounces the selected member's routes on its live BGP
session. The CLI confirms scheduling only; require terminal BMP EoRs for
every negotiated family before conversion, and reject partial captures.

Build the member list from the intended configuration, **not** from the
snapshot. Pass the same `--neighbor` options to both commands. Conversion
then requires a complete capture for each named member. A member with zero
exports contributes no route records, even after End-of-RIB. Without an
explicit list, `diff advertised` can report `in_sync` for the other members
while RS1 alone sends routes to that member. Check ASNs in `rbgp summary`
on both hosts too: an empty export carries no ASN in the snapshot.

Once the members have converged, take a fixed copy in another terminal.
A copy can end inside a BMP message while the listener appends; if conversion
refuses it, take a new copy and retry. Compare only after successful conversion:

```bash
# Terminal 2: replace these examples with the full member list.
members=(--neighbor 192.0.2.12 --neighbor 192.0.2.13)
if ! cp rs2-adjout.bmp rs2-adjout-copy.bmp ||
   ! rbgp diff snapshot from-bmp rs2-adjout-copy.bmp "${members[@]}" > rs2.ndjson.tmp ||
   ! mv rs2.ndjson.tmp rs2.ndjson; then
    rm -f rs2.ndjson.tmp
    echo "Capture copy refused; no comparison performed" >&2
    exit 2
fi
# Exit 0 in sync, 1 divergent, 2 refused.
rbgp diff advertised --against rs2.ndjson "${members[@]}" --ignore-attribute unknown
```

`--ignore-attribute unknown` is needed with RFC 9234 roles configured:
a route server attaches OTC on the wire, so the capture carries it and
gRPC does not expose it; without the flag every route reports as
attribute-changed. This flag excludes **all** unknown/opaque attributes, not
just OTC: the verdict covers the remaining attributes and is not full wire
attribute equivalence. If import policy sets `LOCAL_PREF` (as the
route-server starter's `prefer-rpki-valid` does), the live gRPC view still
carries `local_pref` while an eBGP BMP capture omits it on the wire
(RFC 4271), so add `--ignore-attribute local_pref` as well (or compare two
BMP captures with `rbgp diff snapshots`). A refused conversion names the first peer and family
whose End-of-RIB is missing and writes no snapshot; `--neighbor`
narrows the snapshot to the members that did complete.

Run it after every staggered rollout completes, and on a schedule
between rollouts from the still-running capture; archive the `--json`
report. If a member session is down on one instance, the comparison can
refuse the missing session or show one-sided routes. Restore the session
and repeat the check. For other differences, compare the two hosts' render
receipts, reload timestamps and validation inputs first.

## Maintenance-window flow

Taking RS1 down (upgrade, host maintenance) without a member-visible
routing gap — RFC 8326 graceful shutdown, initiator side (full
semantics and verification in
[operations.md](../reference/operations.md#rfc-8326-graceful-shutdown-community-planned-maintenance)):

1. **Confirm RS2 is healthy and consistent** (the diff above, all
   member sessions established). Two-instance redundancy means never
   starting maintenance while the survivor is degraded.
2. **Drain RS1:** `rbgp gshut --all` (on a terminal it asks for
   confirmation; `--yes` skips the prompt). Outbound paths get the
   `GRACEFUL_SHUTDOWN` community. Members honoring it demote those paths.
3. **Verify the shift** on member routers before stopping RS1. Check
   that the RS2 copies win, not just that RS1's preference dropped.
4. **Do the maintenance.** For a brief daemon
   restart or upgrade, run `sudo rbgp prepare-restart` before
   `sudo systemctl stop rustbgpd` (or `restart`) so plain-GR members that did
   not honor `GRACEFUL_SHUTDOWN` also keep RS1's routes across the stop; see
   [Planned restart](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
5. **Restore RS1**, wait for sessions and full table
   (`rbgp summary`, `rbgp rib sent <member> --count` plausible).
6. **Clear the drain:** `rbgp gshut --all --clear` (the toggle does not
   persist across restart by design — after a restart-type
   maintenance, step 6 is a no-op, but run it when the daemon kept
   running). Re-run the consistency check.

Members that ignore `GRACEFUL_SHUTDOWN` may keep selecting RS1 until
the session closes. Even a rustbgpd receiver with `honor_graceful_shutdown`
enabled only sets LOCAL_PREF to zero on tagged eBGP routes. It compares
LLGR staleness and validation first, and another zero-preference path
can lose on AS_PATH length.

### Taking a member router offline when Graceful Restart is enabled

Stopping a GR-capable member router without draining it first causes
route-server GR helpers to hold its routes stale and blackhole traffic to the
stopped router until its routes expire: after the Restart Time that the member
advertised, capped by `gr_peer_restart_time_max`, or later if both sides
negotiated long-lived graceful restart. Two ways out:

1. **Member-initiated (preferred):** enable `honor_graceful_shutdown = true` on
   both route servers, have the member tag `GRACEFUL_SHUTDOWN` (`65535:0`), and
   wait for traffic to move to its backup path before stopping the member.
2. **Route-server-initiated:** `rbgp gshut --neighbor <member>` tags routes
   **to** that member. Coordinate the [reverse direction](../reference/operations.md#rfc-8326-graceful-shutdown-community-planned-maintenance)
   with the member and verify the traffic shift before disabling the
   session on both servers. When the member returns, clear the drain on
   each server with `rbgp gshut --neighbor <member> --clear` and enable
   the session. The drain survives a disable and re-enable. See
   [Enable / disable a peer](../reference/operations.md#enable--disable-a-peer).
