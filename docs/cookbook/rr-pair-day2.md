# Runbook: RR pair day-2 operations

> **Document class: CURRENT.**

Operate a production route-reflector pair safely.

**When this is you:** Your redundant route-reflector pair is in
production. It follows the
[route-reflector recipe](route-reflector.md), and you need to make
routine changes without dropping the fleet. Rule of thumb for every task
below: change one RR, verify, then the other.

On a [loopback pair](route-reflector.md#config), keep each reflector's
own `listen_addresses` when copying config between them. The pair can
share a `cluster_id`, not a TCP endpoint. Verify the non-client session
between them as well as the client sessions.

Before changing exit sessions, [test the loss and return of an
exit](route-reflector.md#prepare-for-the-failure-of-an-exit). Verify that
clients can use the alternate through either reflector alone.

## GR settings sanity

The RR can retain routes while a client restarts. To keep eligible routes
after the GR timer expires, both sides must negotiate a positive LLGR
stale time for that family. On reconnect, check the
[client's new OPEN](route-reflector.md#failure-modes) before assuming
other clients saw no withdrawals. Check the peer-group settings:

<!-- rustbgpd-config-conformance -->
```toml
[peer_groups.rr-clients]
graceful_restart = true
gr_stale_routes_time = 120
llgr_stale_time = 300
```

During a client restart, watch the helper actually helping:

```bash
rbgp metrics | grep -E 'bgp_gr_active_peers|bgp_gr_stale_routes|bgp_gr_timer_expired_total'
```

`gr_stale_routes_time` is hot-applied per the
[reload matrix](../reference/reload-matrix.md); `graceful_restart` itself binds at
OPEN negotiation, so changing it resets the session (see below).

## Adding a client

If the fleet auto-accepts via a `[[dynamic_neighbors]]` range, a new
client inside the range needs nothing. Otherwise:

```bash
rbgp neighbor 10.0.0.42 add --remote-asn 65000 --peer-group rr-clients --description new-client
# or widen the accept range:
rbgp dynamic-neighbor add 10.0.9.0/24 --remote-asn 65000 --peer-group rr-clients
```

Both persist to the daemon's config file (the `rustbgpd [CONFIG_PATH]`
argument, default `/etc/rustbgpd/config.toml`) before the RPC
returns. The static neighbor inherits RR-client, family, and GR settings from
`rr-clients` without materializing CLI defaults. Verify with `rbgp neighbor --wide`
— the `RRC` column marks reflector clients. Grouping is automatic.
Clients with the same policy can still negotiate different capabilities
and [use different groups](route-reflector.md#failure-modes).

To create a group, policy or neighbor set with its new static clients,
use [one config transaction](../reference/reload-matrix.md#adding-static-neighbors-with-their-group-and-policy).
The addresses must be outside all dynamic ranges.

With `rbgp neighbor <address> add`, an address inside a range is refused with
`FAILED_PRECONDITION` when the range's peer group sets `md5_password` or
`ttl_security`; add it to the config file and SIGHUP instead.

## Config edits: hot vs session reset

Before touching a live RR, classify the edit — the
[reload matrix](../reference/reload-matrix.md) is the index, the daemon is the
oracle:

```bash
rbgp config diff /etc/rustbgpd/candidate.toml
```

`rbgp config diff` and the `plan`, `apply`, `confirm` and `abort` commands
below are `operator_only`: use the local Unix socket or an operator
credential.

Not sure what a value on the live RR *currently* is (an inherited
peer-group timer, a defaulted `hold_time`)? Dump the effective running
config first — defaults resolved, selected default-empty policy lists omitted,
secrets redacted:

```bash
rbgp config effective
```

The diff annotates each changed field. Two classes matter here:

- **Hot-applied** (`description`, `max_prefixes`,
  `gr_stale_routes_time`, `log_level`, `remove_private_as`,
  import/export policy and chain refs, ...): applied **in place** on
  SIGHUP — session task, TCP connection, and FSM untouched; policy
  edits trigger Route Refresh / re-emit.
- **Session reset** (`families`, `add_path`, `graceful_restart`,
  `hold_time`, `md5_password`, ...): applied through an immediate
  delete + re-add of the session on SIGHUP, so the fleet sees a flap
  *now*, not at the next natural reset. Do these one RR at a time and
  confirm the other RR is carrying full state first
  (check `rbgp neighbor --wide` on the peer RR, then check the routes
  clients receive from it in each family).

Mixing a hot edit and a reset edit on one neighbor applies both through
one session rebuild. Some combinations are rejected with no effect. For
example, an `md5_password` or `ttl_security` edit, or a TCP-AO rotation,
cannot share a reload with a policy change plus an export setting change such
as `remove_private_as`, even when the edits are on different peers. Reload the
authentication change first, then the policy and export settings.
`rustbgpd --diff` prints the route a candidate takes; for every rule, see
[SIGHUP reload routes](../reference/reload-matrix.md#sighup-reload-routes).

`[rpki]`, `[bmp]` and `[mrt]` edits are restart-required: SIGHUP keeps the
running values, `rbgp config diff` keeps naming the edited field (for example
`cache_servers[0].refresh_interval` under `[rpki]`), and
`rbgp config last-reload` lists it as a pending restart-required field until
the daemon restarts. See the
[reload matrix](../reference/reload-matrix.md#rpki-bmp-mrt).

## Check both reflectors against one policy source

Render a candidate for each host from the same revision. Keep each host's
router ID, listeners and state directory in its own render. On **each** host,
run these commands against its local socket:

```bash
rbgp health
rbgp config diff candidate.toml
rbgp config effective
rbgp -j rib --prefix 198.51.100.0/24 --explain
```

Check the running version in `health` and record the build or image digest
during a [rolling upgrade](../how-to/deployment.md#upgrade). Two builds can
report the same version. For a binary install, run `sha256sum` on each
executable before starting it. `config diff` compares **one running daemon** to its
candidate: exit 0 means no actionable changes, 1 means differences, 2 means
the check failed. After the first apply, expect 0 there and 1 on the waiting
host. If the second refuses the change, stop. Check the effective policy on
each side and inspect what the client received. An abort or rollback on one
host leaves the other alone. Review a fresh plan on the host you change next.

For a prefix with two paths, compare `best_route`, `best_reason` and the
losing candidates. With the same inputs, rustbgpd's
[unicast selection](../explanation/design.md) does not prefer the oldest
announcement. For example, `lower_bgp_identifier` can pick the same peer
even when the paths arrived in opposite orders. Check validation state and
cluster lists before blaming arrival order. A session between reflectors
can give one a candidate via the other; a reflector rejects a path that
already lists its own cluster. Matching global winners alone do not prove
that a given client received both copies.

Check `rbgp rib advertised 192.0.2.13` on each reflector for that client.
For a [mechanical comparison](../how-to/ribdiff.md), use `rbgp diff advertised`
against the other reflector's snapshot with an explicit `--neighbor` for
each client. Use `rbgp diff snapshots` on two post-policy BMP captures
converted to snapshots to compare ORIGINATOR_ID and CLUSTER_LIST too.
Different cluster IDs can give different lists even for the same path.

## Risky edits: commit-confirm

For anything you would want auto-rolled-back if you cut yourself off,
use a config transaction with a confirm timer instead of SIGHUP:

```bash
rc=0
plan_json="$(rbgp --json config plan /etc/rustbgpd/candidate.toml)" || rc=$?
[ "$rc" -eq 2 ] || exit "$rc"
RUNTIME_SNAPSHOT_TOKEN="$(jq -r .runtime_snapshot_token <<<"$plan_json")"
PLAN_TOKEN="$(jq -r .plan_token <<<"$plan_json")"

rbgp config apply /etc/rustbgpd/candidate.toml \
  --plan-token "$PLAN_TOKEN" \
  --expected-runtime-snapshot-token "$RUNTIME_SNAPSHOT_TOKEN" \
  --confirm-id rr1-edit-$(date -u +%Y%m%d-%H%M) \
  --confirm-timeout 120

rbgp config status                 # pending / confirmed / auto_reverted
rbgp config confirm rr1-edit-...   # keep it
rbgp config abort rr1-edit-...     # or roll back now
```

`pending` with a confirm ID but no timeout or deadline means the daemon
is still applying the change. Before confirming, check the ID, wait for a
future `Confirm deadline` and verify the running change. If the deadline
has passed, check status again for the rollback outcome.

`rbgp config plan` exits `2` when committable (`0` noop, `3` rejected, `1`
error), so capture the exit code under `set -e`. Changing only a neighbor's own
policy chain is refused as `mixed transaction families` (edit the policy
definition, peer group, or global chain, or use SIGHUP; combining it with a
session setting like `hold_time` on that neighbor commits and resets the
session). If the timer expires unconfirmed — or the daemon restarts inside the
window — the pre-commit config is re-applied; SIGHUP and other mutators stay
fenced until settled. Full rules and failure states:
[`operations.md`](../reference/operations.md#the-transactional-quartet-check-compare-commit-confirmed-rollback).

## Policy changes work once both reflectors have them

An import policy for clients on one reflector does not keep a route out of the
network: clients still get it from the other reflector. If the two have
different cluster IDs, the changed reflector has the route again as well,
because the other one reflects it over the session between them, which the
client policy does not cover. In a test, a default route rejected on the first
reflector stayed there, now learned from the second.

So check the decision on the first reflector, not the presence of the route:

```bash
rbgp rib received 10.0.0.11 --rejected   # lists the client's route and the reason
```

Then make the same change on the second reflector and check with
`rbgp rib --prefix 0.0.0.0/0` that the route is gone on both. The same holds
for an export policy: the client has the route from the other reflector until
both have the change.

## Draining an RR for maintenance

Before stopping either RR, check that clients have usable paths from the
other one in every family. The reflectors distribute routes; the clients
forward traffic. Then choose by how long the RR will be down.

**A long or open-ended outage.** Take the RR's routes away before you stop it.
Do not run `rbgp prepare-restart`: clients would keep the paths, and the
stopped RR cannot withdraw them when an exit fails. On this RR, for every
client:

```bash
rbgp neighbor <client> disable --reason "maintenance"
```

The client removes the routes at once on RFC 8538 peers that honor Hard Reset
(`Cease/9`), verified on Juniper cJunos Evolved 25.2R1.8-EVO and FRR 10.7.1.
Nokia SR Linux 26.7.2 with `graceful-restart admin-state enable` kept stale
routes (`u*>x`) until `gr_restart_time` expired even after `Cease/9`; to clear
its paths before stopping the RR, wait out `gr_restart_time` or disable the
peer on SR Linux
(`set / network-instance default protocols bgp neighbor <rr> admin-state disable`,
then `commit now`). Check each client's active paths, then stop the daemon.

After the work, start the daemon. The runtime `disable` does not outlast a
restart, so those sessions come back by themselves. A peer that you disabled on
SR Linux stays down until you enable it there:
`set / network-instance default protocols bgp neighbor <rr> admin-state enable`,
then `commit now`. Check that every session is `Established` before you drain
the other RR.

**A short restart.** Clients can keep the routes:

```bash
sudo rbgp prepare-restart
```

The command prints how soon the daemon must be back: with the settings above
7 minutes at most, or 2 for a client without LLGR or with a stale time of 0.
FRR needs `bgp long-lived-graceful-restart stale-time 300` for the 7 minutes.
The time holds for all families of a session: IPv4, IPv6, VPN and EVPN.
A client that shows `no` loses all of them at the stop. That is the case when
the client has no graceful restart, comes from a dynamic range without RFC 8538,
or when this RR itself [forwards for one of the families](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors),
for example with its own EVPN instance. v0.90.4 and earlier also show `no`
for every client with EVPN that lacks RFC 8538. Such a client needs the
routes from the other RR.
If the work can take longer, run `sudo rbgp prepare-restart --cancel` and use
the first procedure.

In trials, cJunos Evolved 25.2R1.8-EVO advertised the RFC 8538 N-bit by
default and retained IPv4, IPv6, and VPNv4 routes for
`gr_restart_time + llgr_stale_time` when
`family <af> graceful-restart long-lived restarter stale-time` was configured.
SR Linux 26.7.2 enabled the N-bit with `graceful-restart admin-state enable`
and did not advertise LLGR (capability 71) even with
`extended-route-retention` configured, so retention matched `gr_restart_time`
only.

Read the list of neighbors too. A `dynamic neighbor` has to open the new
session itself, also one that keeps the routes. In a trial, FRR 10.7.1 kept a
stale best path and waited for its 60-second restart timer even though its
connect retry was two seconds and the RR was already back.

Check the shortest retention time and allow for reconnection and replay.
If preparation succeeded and the window is long enough, run
`sudo systemctl restart rustbgpd` within five minutes of preparation.
Otherwise cancel with `sudo rbgp prepare-restart --cancel` and postpone
the restart.

Do not use `rbgp gshut --all` (RFC 8326 does not change iBGP `LOCAL_PREF`) or
`rbgp shutdown` (it always sends Cease even after `prepare-restart`). An
ordinary stop sends a Cease too, but an RFC 8538 client can treat it as a
restart and keep the paths. So a closed session does not prove the drain is
complete: look for stale paths on the clients.
See [Planned restart](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).

Check `rbgp neighbor --wide` against the expected client list, including
clients from dynamic ranges. A disconnected dynamic client can be absent
from the list. Compare [advertised routes](#check-both-reflectors-against-one-policy-source)
and the clients' active paths before repeating on the other RR. Equal
counts can hide different next hops. For VPNs, check
[RT membership and VPN exports](l3vpn-route-reflector.md#verify) separately.
