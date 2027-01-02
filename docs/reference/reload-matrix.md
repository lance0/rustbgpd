# Reload Matrix

> **Document class: REFERENCE.**

See when each configuration change takes effect.

Reference for every user-facing config key: what does it take to put a
change into effect?

This doc is the operator-facing index. The authoritative classification
lives in the source — `neighbor_runtime_equal()`, `config_field_impact()`,
`neighbor_change_hot_applicable()`, `classify_sighup_reload()`,
`plan_reload_peer_actions()`, and `ConfigDiff` (in
`src/config/mod.rs`), `reload.rs` (the route dispatch, the sequential
changed-neighbor hot/rebuild partition, and the
per-section error/warn arms) together with the pinning helpers
`pin_unreconciled_daemon_runtime_fields` /
`pin_tcp_ao_startup_only_runtime` /
`pin_rfc8212_posture_startup_only` it
invokes from `src/config/mod.rs`, and
the parse-time `ConfigError` family in `src/config/validation.rs`. If
the matrix and the code disagree, the code is right and the matrix has a
bug — file an issue.

## Reload classes

| Class | Meaning |
|---|---|
| **live** | Change applies in place on SIGHUP or a supported runtime CRUD RPC without requiring a daemon restart. Fields marked "effective next session" bind at establishment; a SIGHUP edit that changes them replaces the session task to apply them. Enforcement of the new setting can still stop BGP, such as a lowered prefix limit exceeded by the current route count. The diff routes through `neighbor_runtime_equal()` / `diff_neighbors()` / `diff_policy()`. |
| **reload-applied** | Change hot-applies to a running subsystem reconciler or derived matcher on SIGHUP / supported runtime CRUD, but unlike per-session `live` the in-memory config snapshot advances only after the subsystem or snapshot consumer **acks** the new desired set. Used by `[[fib_tables]]` (ADR-0061 FIB reconciler) and `[[dynamic_neighbors]]` matcher rebuilds. Surfaced under the `reload_applied.*` keys in `rustbgpd --diff --json`. |
| **restart-required** | Change is accepted at parse time but **pinned back to the live value** for the duration of this reload — the new value won't take effect until the next daemon restart. Surfaced as an `ERROR`-level log line during reload. Until restart, `rbgp config diff /etc/rustbgpd/config.toml` still lists it, because the running snapshot keeps the pinned value. `rustbgpd --diff` compares two files and does not read the daemon, so keep a copy of the old file if you want to see the change after installing the new one. |
| **coordinator-gated** | EVPN runtime tables: supported shapes hot-apply through the ADR-0063 coordinator, and the runtime snapshot advances only after the daemon actors accept the change; unsupported shapes pin back to the committed model (see the EVPN section below). |

These classes describe accepted changes. A candidate that fails parse-time
validation is refused whole and never reaches a field class: the daemon
refuses to start, or a reload keeps the running config. A file can also be
valid by itself and still conflict with a setting that waits for a restart. For
example, with `install_blackhole_discard = true`, turning `honor_blackhole` off
waits for a restart, so `discard_path_attributes = [8]` in the same file is
refused. SIGHUP then changes nothing, `rustbgpd --diff` and `rbgp config plan`
print the conflict, and `rbgp config apply` refuses the candidate: make both
changes with a restart. A reload also changes EVPN before `[[fib_tables]]`, so
it refuses to give a running `[[fib_tables]]` entry's kernel table to a new
`[[evpn_ip_vrfs]]` entry **that would start on this reload**. Move or remove
the FIB table in one reload and add the IP-VRF in the next one. If the daemon
started without an IP-VRF, it can move the FIB table now and leave the first
IP-VRF pending until restart. See
[Rejected configurations](#rejected-configurations-parse-time)
and [Validation-only constraints](#validation-only-constraints).

## SIGHUP reload routes

These routes describe a candidate, not permission to apply it. A
[pending confirmation](operations.md#when-config-changes-overlap) stops
SIGHUP before it reads the TOML or datasets, even for a dataset-only refresh.

The classes above say what happens to one field. `classify_sighup_reload()`
in `src/config/mod.rs` says how a whole candidate is executed, and
`reject_unappliable_sequential_reload()` then rejects a sequential candidate
that carries changes that route cannot apply (below). `rustbgpd --diff` and
`rbgp config diff` print the result as `SIGHUP reload route`, unless the reload
would be accepted and apply nothing; `--json` always has it in `sighup_reload`.
For a rejected route, the text and `reload_applied` list no applied changes:

| Route | Candidate | Guarantee |
|---|---|---|
| **generation** | Static or interface-only `[[neighbors]]`, `[peer_groups]`, BFD profile definitions or member attachments (including a `[[dynamic_neighbors]]` range's `bfd`), inline policy / neighbor sets / global chains, `[policy.conditional_advertisements]` definitions and neighbor or peer-group attachments, `[policy.route_flap_dampening]` parameters, `.rpol` load settings or content, dataset contents, dataset bindings (added, removed, or re-mapped `[policy.datasets]` entries), or outbound prefix maxima changed without an incompatible family. This includes adding or removing a whole static neighbor that carries `md5_password` or `ttl_security` | One owned runtime generation: one action per static neighbor from one resolved candidate; a later failure restores retained state and rejects cleanly when compensation is confirmed. Uncertain settlement recovery-fences the daemon. One step runs after the commit: removing the listener's MD5/GTSM entry of a neighbor that left. If it fails, the new config stays applied and the reload reports `known_partial` |
| **sequential** | No generation-class or dataset change, or a generation-class change together with TCP-AO rotation or a listener MD5/GTSM edit while dataset contents, dataset bindings, and BFD profiles and attachments are unchanged | The existing per-subsystem steps. A listener MD5/GTSM edit applies before the remaining steps; a later failure reconciles the listener with the acknowledged partial runtime's inventory before halting with an authoritative known-partial receipt (a reconciliation that cannot settle fences as known divergence) |
| **rejected** | A sequential reload (TCP-AO rotation or listener MD5/GTSM edit) changes both policy (catalog, datasets, inline rules or chain attachments) and export settings on any group or neighbor. `--diff` and SIGHUP reject even edits on different peers, a dynamic group's chain change with `route_server_client`, or moving `remove_private_as` between group and neighbor without changing its final value. | No effect. Split into two reloads: apply authentication separately, then reload policy and export settings together. |
| **rejected** | A sequential reload changes inbound prefix limits or their action alongside an import policy change. This check includes group and neighbor edits on different peers, counts a changed named policy of a neighbor that the reload removes, and treats changes to `.rpol`, dataset bindings or a named neighbor set as possible import changes. | No effect. Reload authentication separately, then reload policy and limits together. |
| **rejected** | A sequential reload changes `discard_path_attributes`, `accept_origin_validation_state`, `next_hop_ownership` or `allow_own_as` for a neighbor whose import policy changes in an earlier step: its peer group's import policy, unless the neighbor sets its own, a named policy it uses, or `.rpol`, a named neighbor set or the global import chain, which count for every neighbor. The same holds for accepted dynamic members, and for a peer group that no static neighbor uses, because a member can outlive its range. The config does not show such a member in a group that also has static neighbors, so that reload is not refused for it: it runs the new policy with its old settings until it reconnects. A neighbor or peer-group record that changes both by itself is one rebuild and is accepted. | No effect. Reload authentication separately, then reload policy and these settings together. |
| **rejected** | Dataset content/binding or BFD profile or attachment changes combined with TCP-AO rotation or a listener MD5/GTSM edit; a sequential candidate that adds, removes or edits an interface-only neighbor, directly or through its peer group, or that edits `[policy.route_flap_dampening]`; a sequential candidate whose peer-group edit adds or changes a config-file-only group field (below), or that changes a conditional-advertisement definition or neighbor attachment; or a generation-class/dataset change combined with `[[dynamic_neighbors]]` edits other than a range's `bfd` alone, EVPN runtime tables, `[[fib_tables]]`, or `honor_graceful_shutdown` / `honor_blackhole` | No effect; apply independently reloadable families separately |

The sequential route applies peer-group edits as `SetPeerGroup` definitions,
which cannot carry the config-file-only group fields: `admin_down`,
`admin_down_reason`, `tcp_mss`, `role`, `strict_role`,
`prefix_orf_receive`, `disable_ipv4_unicast`, `link_local_next_hop`, `bfd`, the slow-peer knobs,
the per-family and received prefix limits, `max_prefix_action`,
`max_prefix_warning_percent`, `next_hop_ownership`, `interpret_rfc1997`,
`accept_origin_validation_state`, `retain_pre_policy`,
`rs_control_communities`, `send_non_transitive_extended_communities`,
`fast_external_failover`, `log_level`, `route_flap_dampening`,
`gr_eor_grace_time`, and `conditional_advertisements`. A sequential candidate that adds or changes one of them is
rejected, and the reason names the group and field, for example
`peer group "edge" strict_role changed together with listener inbound
MD5/GTSM inventory`. Split the reload: apply the TCP-AO or listener change
and the peer-group change separately. Outbound prefix maxima of a group
that already exists apply through their own step and do not cause this
rejection; on a group the same reload adds, they do. A `tcp_mss` change the
reload pins until restart does not cause it either.

For the policy and export settings rejection, the export settings are
`route_server_client`, `rs_control_communities`, `interpret_rfc1997`,
`route_reflector_client`, `orr_vantage`, `per_client_best`,
`local_ipv6_nexthop`, `remove_private_as`,
`send_non_transitive_extended_communities`, `role`, `families`,
`disable_ipv4_unicast`, `link_local_next_hop`, `prefix_orf_receive`,
`add_path` and `llgr_stale_time` on a neighbor or peer group, and
`remote_asn` on a neighbor.

A *listener MD5/GTSM edit* changes the inbound MD5 password or GTSM setting of
a static neighbor that stays configured, directly or through its peer group,
or of a `[[dynamic_neighbors]]` range. A static neighbor joining or leaving
with its own `md5_password` or `ttl_security` is not an edit. The generation
installs the joining neighbor's listener key or GTSM selector before it adds
the session, and withdraws a departing neighbor's entry only after the
session is removed. If the generation fails, the peer manager restores the
prior sessions first, and then the listener's prior MD5 keys and GTSM
selectors return. A departing neighbor's entry is still in place when its
session is re-added. A re-added session is new: its TCP connection, uptime,
and counters start again. If the generation applies but the withdrawal step
cannot reach the listener, the reload returns a known-partial receipt. The
entries it leaves cover only addresses that are no longer configured.

Disabled `[policy.route_flap_dampening]` parameter edits use the generation
snapshot too. A sequential candidate with incompatible families that edits
the block is rejected before any effect; there is no RIB activation yet.

Daemon restart-required fields are pinned on every route.
An explain-only change stays sequential; `[policy.explain]` is carried with the
candidate when another change selects the generation route.

## Session-establishment caveat

Several **live** fields bind at session establishment (OPEN negotiation,
socket creation, or registration with the RIB manager), not mid-session.
Examples: `md5_password`, `families`, `add_path`, `graceful_restart`,
`hold_time`, `min_hold_time`, `route_reflector_client`. These are not
restart-required, but applying them takes a session reset — and on
SIGHUP reload of a static neighbor the reconciler performs that reset
**immediately**: any changed session-reset-class field routes the
neighbor through the session rebuild path (delete + re-add of the
session task), so the new value is negotiated right away rather than
waiting for a natural flap. The matrix calls this out per row as
"live (effective next session)"; `rustbgpd --diff` annotates these
fields "session reset".

An ordinary rebuild closes the old session with Cease/Other Configuration Change (6/6),
without an [RFC 8538](https://www.rfc-editor.org/rfc/rfc8538.html#section-4)
Hard Reset. Routes learned from that session are withdrawn
and re-learned, with one exception: if the old session has `graceful_restart`
enabled and the peer advertised GR with the Notification (N) bit, routes in
the peer's advertised GR families are held stale. Other families are still
withdrawn. Retention ends when the replacement session completes recovery or
the GR (and, where negotiated, LLGR) timers expire. This uses the old session's
negotiated capabilities and running configuration, including when the reload
changes the GR settings themselves. The explicit purge reset for
`discard_path_attributes` bypasses this retention.

If the old session is already down when it processes the rebuild's stop, the
rebuild withdraws routes retained by its previous connection under GR or LLGR.
A changed import chain withdraws those routes only when the enclosing operation
commits: after the whole reload or peer-group edit succeeds, or after a config
transaction persists the candidate. Installing the chain on one member does
not withdraw its routes. A disconnected neighbor cannot answer Route Refresh;
it can advertise the routes again after reconnecting. All of these go through
the new chain. A later reload that changes neither this chain nor its data
therefore asks for none of them, and a neighbor without Route Refresh does not
hold it up. An unchanged chain leaves the routes in place. Rollback preserves
routes that predate the change if the peer stayed down throughout the edit.

Static-neighbor edits whose **every** changed field is hot-applied
(`description`, `admin_down`, `admin_down_reason`, `max_prefixes`, `max_prefixes_ipv4_unicast`,
`max_prefixes_ipv6_unicast`, `max_prefixes_received_ipv4_unicast`,
`max_prefixes_received_ipv6_unicast`, the non-unicast `max_prefixes_<family>` keys,
`max_prefix_action`, `max_prefix_warning_percent`, `max_prefixes_out_ipv4_unicast`,
`max_prefixes_out_ipv6_unicast`, `max_prefix_restart_seconds`,
`gr_peer_restart_time_max`, `gr_stale_routes_time`, `gr_eor_grace_time`,
`local_ipv6_nexthop`, `remove_private_as`, `retain_pre_policy`, `fast_external_failover`, `log_level`, the
import/export policy and chain fields, and `conditional_advertisements` on
the generation route) are applied **in place** without
replacing the session task. Policy edits trigger the usual Route Refresh /
Adj-RIB-Out re-emit. Enforcement of newly applied limits can still stop BGP:
for example, with `max_prefix_action = "shutdown"`, lowering a per-family
inbound cap below the current count tears down the session immediately. Mixing
a hot-applied edit with a session-reset edit on the same neighbor applies both
through one session rebuild.
On the generation route, a static neighbor awaiting replacement or removal
keeps its old import and export chains, including their dataset contents,
until the old session stops. If conditional advertisements or datasets also
change, neighbors being replaced pause new announcements until the generation
applies or rolls back.
When a generation or a live peer-group edit changes export policy and wire
settings together, affected sessions pause new announcements until both
changes apply or both roll back.
Already queued updates keep their original settings. Graceful Restart helpers
can still withdraw stale routes during the pause.

When a reload, catalog edit or config transaction changes a conditional
advertisement and an export chain, a route must pass both gates until the new
chain is in place. The prior gate keeps its last decision while the new one
tracks condition changes and settle timers. A delayed reconcile can delay
newly permitted announcements. A route already sent that only the new gate
suppresses can remain advertised until the closing install succeeds and the
peer resyncs. On rollback the old gate stays in force until
the prior chains are restored. An interface-only neighbor awaiting a rebind
keeps its old gate until that session stops.
Changing a neighbor's peer group installs the new gate before the replacement
session starts. A commit awaiting confirmation uses the committed gate.
Aborting it or letting it expire applies both gates again during the revert.

In `rustbgpd --diff --json`, a field's `impact: "hot_applied"` describes
this in-place application path; it is not a promise that BGP stays Established.
`impact: "session_reset"` and the `summary.sessions_will_reset` count describe
session replacements required to apply the configuration. The count does not
predict additional stops caused by enforcement of the new limits or admission
rules, which depend on runtime state. The daemon leaves out an interface-only
neighbor that has no peer yet; `rustbgpd --diff` does not know that and counts
it. A group edit counts each static neighbor once, even if a sequential reload
replaces it twice. `summary.dynamic_ranges_with_resets` counts affected ranges
separately. A range can have no live members or many. SIGHUP counts a range
when a `discard_path_attributes` change resets its members. A transaction plan also counts
changes that SIGHUP applies in place, except for
[fields that keep the session](#neighbor-fields-that-keep-the-session).

In diff JSON, `reload_applied.bfd_profiles` lists profile edits. Check
`restart_required.bfd_profiles` for profiles held until restart and
`reload_again.bfd_profiles` for those you can apply with another reload.
For the [SRv6 VPN edge](#srv6-vpn-edge), read `vrfs_changed`, `srv6_changed`
and `srv6_locators_changed` under both `reload_applied` and `restart_required`.
One file can include both kinds of change.

---

## Transaction overlay

The matrix above describes what SIGHUP reload or targeted runtime CRUD does with
each config field. ADR-0076 config transactions add a stricter overlay:
`PlanConfigTransaction` may reject a SIGHUP-hot-applied change unless the daemon
has a rollback-capable transaction executor for that exact impact shape.

Current transaction support includes pure `[[fib_tables]]`, pure
`[[dynamic_neighbors]]`, static `[[neighbors]]` add/delete/modify,
interface-only `[[neighbors]]` add/delete/modify (alone or with catalog,
live-policy or reshape changes; see
[Interface-only neighbors](#interface-only-neighbors)), catalog-only
policy / neighbor-set / peer-group / global-chain changes, pure live
policy-chain impact for static neighbors or accepted dynamic peers, and
peer-group/session reshape impact. Reshapes include static-neighbor peer-group
reassignments and peer-group field edits, also of fields that SIGHUP applies in
place, such as `max_prefixes` or `conditional_advertisements`. Only an edit that
moves the members' policy chains and no session setting keeps their sessions;
the plan marks the others `session_reshape`. Likewise, adding or removing an
explicit static-neighbor `local_address` that matches the effective
`[global].listen_addresses` still resets that neighbor during
`ApplyConfigTransaction` (unlike SIGHUP, which hot-applies same-source changes
in place). The transaction executor captures
prior static peer configs and restores them if apply or persistence fails, and
after a successful persist it gracefully resets the live dynamic sessions an
affected range covers so they re-accept under the committed config (ADR-0086);
see
[Which dynamic members are reset](#which-dynamic-members-are-reset). Targeted peer-group RPCs
and SIGHUP partition a group edit's changed fields by impact class: an all-`live`
change set applies inherited runtime knobs in place to static and accepted
dynamic members without replacing sessions. A set mixing in a session-reset, restart-required, or
unclassified field reshapes affected static members; accepted dynamic sessions keep
their running session settings until reconnect, except for the explicit
`discard_path_attributes` purge. The peer-group section below describes the
separate policy, prefix-limit and restart-scheduling updates.
A policy transaction reaches the live dynamic sessions of an affected group,
except those whose session settings wait for a reconnect. That includes a
session whose range has since been narrowed, replaced or removed, as long as a
`[[dynamic_neighbors]]` range still uses the group. Once none does, a
transaction leaves the session on the policy it runs and
[names it in the reply](#which-dynamic-members-are-reset); a targeted policy or
peer-group RPC, or a reload that changes only policy, still updates it.
A transaction refuses a change to `peer_group` or `remote_asn` on an existing
dynamic range. Use SIGHUP instead. The new settings apply to future connections.
Changes to neighbors, peer groups and policy can go together; see
[Neighbors, groups and policy in one transaction](#neighbors-groups-and-policy-in-one-transaction).

### Neighbors, groups and policy in one transaction

One transaction can add, change and delete static and interface-only neighbors
together with peer groups, named policies, neighbor sets, global chains and your
own prefixes in [`[[networks]]`](#networks). It makes one file write, one
history entry and, if requested, one confirmation deadline.

- A neighbor whose only change is its resolved policy keeps its session. The
  sections below say which other edits keep it. Two such edits of one neighbor
  can still reset it: `gr_stale_routes_time` alone does not, but together with a
  new import chain it does. The `Plan:` line of `rbgp config plan` counts the
  sessions that will reset. If it is more than you expect, split the change.
- A group edit does not reset a neighbor that overrides every changed setting.
- `[[fib_tables]]`, `[[dynamic_neighbors]]`, unused `[[bfd_profiles]]` and the
  [SRv6 VPN edge](#srv6-vpn-edge) still need a transaction of their own. A plan
  that combines one of them with a neighbor, group or policy change is refused.
- `[bmp]` can go with one kind of change, for example with added neighbors. It
  cannot go with a mix that needs this combined path, for example a changed
  neighbor and a new policy. The plan then reports `mixed transaction families`.
- No transaction changes which neighbors use BFD, even alone. Use SIGHUP.
- `[policy.explain]` and `[policy.reject_retention]` combine with neighbors,
  groups and policy.
- The running config must not already refer to the name of a new group, policy
  or neighbor set.
- A change that the running listener must follow needs SIGHUP instead. This
  includes adding or deleting a neighbor with `md5_password` or `ttl_security`.
  Other edits of such a neighbor are fine.
- The usual BFD and restart restrictions apply.

The daemon writes and syncs the new file next to the old one, changes the
sessions, and then renames the file. Until that rename, the lower of the old and
new `max_prefixes_out` limits applies. If a step or the rename fails, the daemon
takes back every step and the reply says so. If it cannot learn within five
minutes whether the new file is in place, it stops with exit status 70 instead
of guessing; see the
[settlement contract](../how-to/settlement-watchdog.md).

Neighbors can exchange routes under their new policies before the daemon
renames the file or you confirm. A concurrent read may show a part of the
change. Use the change's reply to judge success. Even a successful undo cannot
recall routes already sent. During a combined change, `rbgp config effective`
gets its answer after the rename. During a change of one kind, it can show the
new config before the file is in place.

A history rollback is a new change to an older config. If it fails, the daemon
takes back its steps and the running config stays, as for any other change.

Abort and expiry use the same path in the other direction. A neighbor that this
undo brings back keeps what an operator did to it during the confirmation
window, such as `rbgp neighbor ADDR disable`.

An abort or expiry never goes back to the change that it removes. If it fails
after its first step, for example because a neighbor does not start again, the
daemon stops with exit status 70 and its next start restores the earlier config.
The log has the reason after `config transaction could not settle`.

If the daemon cannot write the earlier file, because the disk is full or
somebody edited the config file, nothing changes: `rbgp config status` shows
`abort_failed` or `auto_revert_failed`, the new config keeps running and other
config changes are refused. Free the disk, or put the file back as the
transaction wrote it. The newest history entry usually has that text, but
history is a best effort: the entry can be older, or hold only metadata.
[Check it against the running config](configuration.md#undo-an-edit-of-the-config-file)
first, and use your own copy if it differs. To have one, copy the config file
right after each apply with a confirmation deadline. Then run
`rbgp config abort ID` instead of a reload, which the pending transaction
refuses. After `auto_revert_failed` no timer does this for you.

### Adding static neighbors with their group and policy

New static neighbors can bring the groups, named policies and neighbor sets
they use. The plan lists the additions separately.

- Two neighbors cannot have the same address and interface.
- A new neighbor at the address of a live dynamic member replaces that member,
  also if the member's range is gone. A member that an operator disabled is the
  exception: enable it first.
- If the change only adds neighbors with what they use, and their addresses and
  group names are free, the daemon adds them without the combined path. If a
  dynamic member takes such an address or group between the plan and the apply,
  the reply can be `FAILED_PRECONDITION`. Plan again: the new plan uses the
  combined path.

Abort or expiry removes all additions. Names can disappear before the last
session closes. Each session keeps its compiled policies until it closes.
After confirmation, one transaction or a history rollback can delete the
neighbors with their groups, policies and sets.

### Neighbor fields that keep the session

If the resolved settings of a static neighbor stay the same, a transaction
or generation reload keeps its session. An explicit `local_address` and
an implicit listener source are different settings for a transaction, even
when they select the same IP. Both diff commands show the
changed fields as `configuration only` (`config_only` in JSON). For example,
writing `hold_time = 90` when the neighbor already inherits 90 saves an
override. Later group edits no longer change that timer. Removing the override
or undoing the transaction restores inheritance.

**On a sequential reload, pin the value first.** Apply the override in a
separate reload before changing the group. If both edits arrive together,
the group step can reset the session before the member override takes effect,
even though the final timer is unchanged. The diff names the neighbor at
the group step and reports `session_reset` for the override.

This also applies when you send back the output of `rbgp config effective`.
It spells out many defaults and inherited values. Replace every `<redacted>`
placeholder with the real secret before submitting the file. Peer-group and
policy edits can go into the same transaction.

A transaction that changes only these fields of a static `[[neighbors]]` entry
applies them in place, as SIGHUP does, and the session stays up:

- `description`, `admin_down_reason`, `log_level`, `gr_eor_grace_time`
- `gr_peer_restart_time_max`, `gr_stale_routes_time`
- `local_ipv6_nexthop`, `remove_private_as`

`log_level` is the exception: a transaction saves it, and it takes effect at the
next SIGHUP or restart. If a transaction deletes a static neighbor, a dynamic
member at the same address can still use the deleted neighbor's log level
until that reload or restart.

An eBGP session without an IPv6 next hop holds back IPv6 unicast. Setting
`local_ipv6_nexthop` on it sends those routes at once. Removing the value again,
by an edit, a SIGHUP or an undo, withdraws them. Until the session restarts,
`--explain` then reports each route as denied instead of an unsupported family,
and each refusal counts in `bgp_exact_export_rejections_total`
(`missing_ipv6_next_hop`).

The same holds when the transaction is aborted, times out or fails. An edit of
the last four can be refused, with no effect, while the RIB has no room for the
routes that the neighbor sent or when its session does not answer in time. Its
undo is not refused: it then rebuilds the neighbor, which resets the session.
The abort reply or the automatic rollback status names each neighbor whose
session reset for that reason.

For other changes to resolved settings a transaction resets the neighbor's
session, although SIGHUP applies many of them in place, such as the prefix
limits and `admin_down`. The plan then lists `effective neighbor session
reshape` among its supported sections, as it does for a peer-group edit that
resets members. `rbgp config plan` reports static session replacements and
dynamic ranges separately. Only eligible members at apply time reset.
To change such a field without a reset, edit the config file and send
SIGHUP.

A direct edit of a neighbor's import or export policy or chain also keeps the
session, like an edit of the policy that it names. If the same edit changes a
setting that rebuilds the neighbor, such as `hold_time`, the rebuilt neighbor
takes the new chain.

### Which dynamic members are reset

A config transaction that changes a peer group's session settings resets the
group's live dynamic members. So does a `discard_path_attributes` change,
through `SetPeerGroup` or SIGHUP as well; that reset also withdraws the
member's routes. So does a transaction's reset if the group's import policy
changed, because the old policy accepted them. A policy with another name counts
as a change, even if its rules are the same. Any other reset lets graceful
restart retain them. The ranges configured now decide, not the range that
accepted the member:

- A member is reset if the range that covers its address now, by longest
  match, uses its peer group and accepts its AS number. That includes a member
  whose range has since been narrowed or split.
- Any other member stays up, because it might not be accepted again: no range
  covers it, a range of another group does, or the range takes another AS. A
  range with `remote_asn = 0` takes any AS except the local one when its group
  sets `route_server_client`, `role`, `next_hop_ownership` or
  `remove_private_as`. A member that has only just connected also stays up if
  its AS number is not known yet and the range might not take it.
- A disabled member has no session to reset. Neither has a disconnected member
  whose routes graceful restart retains; those routes stay until it reconnects
  or the restart timers expire, unless the transaction also changed the import
  policy, which withdraws them. Both take the new settings on their next
  accepted connection.

A member that stays up because no range would accept it into its group again
keeps what the change did not reach until its session ends. That includes a
member of a group that no range uses any more. The daemon reports it whenever a
change to what its group gives its members leaves it behind, with what it kept:
`policy`, `session settings`, or `policy and session settings`.

- The reply to a config transaction gives the number of these members and names
  up to ten.
- `rbgp reload` and `rbgp config last-reload` list each under unapplied
  operations as `neighbors.left_running <peer> (<what it kept>)`. The reload is
  still `complete`.
- A read-only check can time out. The reply then says that the daemon could
  not check, or the reload lists `neighbors.left_running unknown (check not
  completed)`. The commit or reload stands. When a transaction also resets
  dynamic range members, the same request owns the resets and withdrawals.
  The read timeout does not bound that work. The
  [settlement watchdog](../how-to/settlement-watchdog.md) still applies.
- The daemon also logs a warning in every case. For `SetPeerGroup`,
  `DeletePeerGroup` and a gNMI `Set`, whose replies have no field for this, only
  the log names the members.

To move such a member to the new settings, configure a range that accepts it,
then reset its session. You can also end its session; it can then come back into
its group only if a range accepts it.

An abort or automatic rollback of a confirmed transaction resets members by the
same rules. If it leaves members up that do not run the restored config, or
cannot confirm the reset of some, the abort's reply and the recorded outcome in
`GetConfigTransactionStatus` say so and name up to ten of each. A member that the
transaction left alone usually runs the restored config already, and is then not
named. A member whose reset was not confirmed may still run its old settings
until it reconnects.

Identical peer-group or peer-group-membership mutations are treated as runtime
no-ops: they return success without publishing a policy event or rebuilding
sessions.

For grouped export-only changes,
[ADR-0105](../adr/0105-grouped-export-policy-transition.md) documents the
single-owner transaction, its one-cohort-plus-remainder partition, the
RIB-local atomic commit boundary, and the compensating rollback used across
session and RIB actors.

For an in-place export change, a missed session-state reply does not tell
the daemon whether the RIB still has an outbound registration. Once the
session's export policy is known, the daemon asks the RIB to replace the
policy for that peer. A timely acknowledgment can finish an export retry,
including a retry of an unchanged honor setting. If the RIB has no entry
for that exact peer after a missed probe, a fresh change can finish for
the same static session with no competing owner: its next registration
uses the policy it acknowledged. The same inference does not hold for a
dynamic peer, which can reconnect under a different range or group.
Absence does not finish an older retry. If the session answers its state
query and accepts a different policy, that policy supersedes the old
retry on success. Rolling back the change restores any unfinished old
work. A different neighbor at the same address does not prove absence.
These rules do not waive a required preflight or import Route Refresh.
A RIB acknowledgment does not confirm receipt of a BGP UPDATE by the client.

When a batched export-policy change or rollback moves a client with an
outbound prefix limit, each paced RIB command moves at most one such client.
Its resync enforces the client's own limit. On large tables, each move is a
full-table step that can delay updates for every peer on the daemon. Other
clients in the same command follow the usual time budget. If every mover for
a destination has a limit, building a new destination table can occupy one
RIB turn, even when an unlimited client stays in the old group. Emptying
the old group can also free its table in one turn. Either turn can delay
updates to other groups. Account for the individual resyncs and repeated
fleet bookkeeping when planning a large change. During startup, each command
can also revisit family waiters for each client whose summary it captures.

## `[[neighbors]]`

The diff key is the `(address, interface)` pair. Changing either is
treated as **delete + add** by the reconciler — the old neighbor is torn
down, the new one starts fresh. `remote_asn` is *not* part of the diff
key: an ASN edit flows through reconcile as an immediate session rebuild
under the new ASN (the same delete + re-add semantics, applied in one
reload).

An accepted IPv6 link-local peer retains its interface scope during unrelated
reloads and hot updates, even if the interface is temporarily missing. Changes
that add or replace a session, including an interface-name change, still require
fresh interface resolution before any reload effects. Configuration impact
planning and policy-only transactions also retain the scoped peer in their
policy targets without requiring a fresh interface lookup. Transaction edits
that rebuild sessions still require fresh scope resolution during planning. The
abort or timeout of a confirmed transaction does not: the restored neighbor
waits for its interface, as at startup.

### Inbound limits and import policy

When a live edit changes both the import chain and inbound limits, the new
limits apply from the first UPDATE evaluated by the new chain, including
Route Refresh replies. Rollback restores the pair. The limit-only behavior
in the table below is unchanged.

With `shutdown`, the accepted count may already exceed the new limit before
the peer replays routes that the new chain denies. That excess has up to
five minutes from installation to drain. A second combined edit keeps the
first deadline. A warning threshold change or a limit change in another
family leaves the allowance intact. Growth above the inherited count trips
the limit, and each drop in usage reduces the allowance. If input is waiting
for RIB admission at the deadline, the session allows up to five extra
seconds for buffered replies. Remaining excess shuts the session down,
even if the peer sent nothing. Received-prefix limits count before policy and get no
allowance. With `block`, existing routes stay but new prefixes cannot take
a slot beyond the new limit.

A session that keeps
[pre-policy routes](configuration.md#keep-pre-policy-routes-retain_pre_policy)
replays them itself, and its order is not the peer's. Until that is done,
`shutdown` allows for the routes accepted at the change on top of the limit,
also when only the policy changed. `block` keeps what an accepted-prefix limit
withholds and evaluates it again when there is room.

If a reload or `SetPeerGroup` rolls back after a tighter inbound limit
stopped a neighbor, restoring the settings cannot undo the disconnect.
After a clean rollback, rustbgpd requests one restart if the reported count
fits the restored limit and the same session still owns the shutdown.
Dynamic neighbors must reconnect to rustbgpd. Their new sessions do not
inherit the old BFD hold. For static neighbors, strict BFD still applies,
as does a BFD failure handled before the prefix-limit notice. A failed
restart request leaves a scheduled restart in place.

Check the rejection for neighbors that stopped during the change. After
a clean rollback, rustbgpd lists newly latched neighbors with the scope,
count and limit, even if only the import policy changed. A shutdown notice
may already have been queued under the old policy. Check the restored
limit before running `rbgp neighbor <addr> enable`. The list includes
restart requests and reports how many entries it omitted if it fills up.

An earlier shutdown, an Add-Path violation or a count above the restored
limit still requires normal recovery. A wider import policy can raise the
accepted count even when the limit stays the same. Rollback does not
recount routes under the old policy or restart a neighbor solely because
the policy changed.

A refused configuration transaction, a commit-confirm abort or a timeout
can restore a different session. After a successful rollback, rustbgpd
also requests a restart for a neighbor stopped by the trial limit if the
reported count fits the restored settings. This includes a change from
`warning` to `shutdown`. Every count fits a restored `warning` or `block`
action, which stops no session. A dynamic neighbor must reconnect under the
restored range. One that exceeds the trial limit while the rollback is
already resetting its session can stay stopped until you enable it. An
interface-only neighbor with no address waits for its next binding. After
an operator enable or disable during the trial, or a second shutdown, the
rollback requests no restart.

A neighbor that stays stopped follows the restored
`max_prefix_restart_seconds`. If the change had canceled its countdown, or
the neighbor was stopped under a different interval or none, a new countdown
starts at the rollback. None starts if:

- the timed restart already failed
- the neighbor was waiting for an explicit enable before the change
- an operator disabled it
- a session-crash latch or a dampening capacity block holds it
- the restored settings set `admin_down`, even if an operator had enabled
  the neighbor. This also cancels a countdown that started during the change,
  unless the stopped session was already running before it or the rollback
  does not change the neighbor's settings

Confirming the change keeps the trial limit and does not restart the neighbor.

### Administrative state

`admin_down` is the configured boot state and the runtime
`rbgp neighbor <addr> enable|disable` toggle stays transient
([ADR-0043](../adr/0043-config-persistence.md)):

- At startup, and whenever a neighbor is added, `admin_down = true` adds the
  peer disabled. It makes no connection attempts, refuses inbound
  connections, reads 0 in `bgp_peer_admin_enabled`, and stays listed in
  `rbgp neighbor`.
- On reload, only a *change* to the resolved `admin_down` acts. Setting it
  disables the peer: an Established session receives Cease/Administrative
  Shutdown with `admin_down_reason` as its RFC 9003 shutdown communication,
  inside a Cease / Hard Reset when the peer negotiated RFC 8538 Notification
  Graceful Restart, so neither side keeps the other's routes as stale.
  Clearing it enables the peer.
- When a reload sets `admin_down` in place, it queues the stop without
  waiting for room in the session's command queue. The reload can finish
  as `complete` while the session is still up. The peer is disabled, and
  the stop stays ahead of any later enable. If the stop is still waiting
  when the peer changes finish, `rbgp reload` and
  `rbgp config last-reload` list the peer under unapplied operations as
  `neighbors.stop <peer>`. The rest of the reload can take longer, for
  example to restore the RIB after a rejection. A session that stops or is
  replaced in that time can still be listed. A rejected reload lists it too,
  when it had enabled the neighbor before a later step failed: the neighbor
  is disabled again, and its session may start before it takes the stop. The
  log warns when a stop has to wait, and `rbgp doctor` warns while the
  session is up.
  The receipt is not updated when the session stops later;
  `rbgp neighbor <addr>` shows that.
- Clearing `admin_down` does not acknowledge a max-prefix latch, a
  session-crash latch or a dampening capacity block, whether the reload
  applies in place or rebuilds the session. The cleared key is recorded, but
  a held peer stays disabled, with the latch shown in `rbgp neighbor`, until
  `rbgp neighbor <addr> enable`, and the reload logs a warning naming that
  command. A max-prefix latch also ends when its `max_prefix_restart_seconds`
  countdown runs, if the countdown is still armed; setting `admin_down` on a
  latched peer cancels it. Crashes below the latch threshold stay recorded.
- An aborted or expired configuration transaction that had set `admin_down`
  enables the neighbor again only if no operator disabled it, before the
  transaction or during it.
- While the resolved value is unchanged, a reload keeps the runtime toggle. A
  runtime `enable` of a config-down peer therefore lasts until the next
  daemon restart or a reload that changes `admin_down`; a runtime `disable`
  of a config-up peer lasts the same way.
- Deleting a neighbor ends its runtime toggle. If the delete is undone, by a
  refused save, a rejected reload, or an abort or timeout of a confirmed
  transaction, the neighbor comes back with the toggle
  ([Operations](operations.md#config-diff-dry-run-reload)).
- A runtime `enable`, `disable`, or start or end of a graceful-shutdown drain
  that lands while a transaction is applying is kept if that transaction fails
  and rolls its neighbor changes back. A neighbor that only the failed
  transaction added goes away with what was set on it, also where it had
  replaced a connected dynamic peer: that router reconnects through its range,
  enabled and not draining.

| Field | Class | Notes |
|---|---|---|
| `address` | live (delete + add) | Change the address and reload. The old neighbor is removed and the new one starts fresh. The address change itself needs no daemon restart. |
| `interface` | live (delete + add) | Changing the interface changes the neighbor's identity. Reload as for `address`; for an unnumbered neighbor without an address, see [Interface-only neighbors](#interface-only-neighbors). |
| `remote_asn` | live (session reset, identity) | Not part of the diff key: on SIGHUP the reconciler rebuilds the session immediately with the new ASN. Equivalent to delete + add of the neighbor — no daemon restart needed. Annotated "session reset: peer re-established with new ASN" by `rustbgpd --diff`. |
| `description` | live | Metadata only; hot-applied in place — session task untouched, also by a config transaction. |
| `admin_down` | live | Hot-applied in place through the operator disable/enable path; see [Administrative state](#administrative-state). Setting it sends Cease/Administrative Shutdown with `admin_down_reason`; clearing it starts the session unless a max-prefix latch, a session-crash latch or a dampening capacity block holds the peer, which stays down until an explicit enable. Mixed with a session-reset edit, the peer is rebuilt once and comes back in the new state; a rebuild that takes the peer down also sends `admin_down_reason`. A reload that fails and is compensated restores each peer's prior administrative state, including a runtime toggle. |
| `admin_down_reason` | live | RFC 9003 shutdown communication, at most 128 bytes. A change is recorded in place and sent with the next `admin_down` shutdown. |
| `peer_group` | live (session reset) | A reassignment changes the peer's effective inherited config, so SIGHUP reconcile (and the transaction session-reshape executor) rebuild the session. Group *field* edits on an unchanged membership hot-apply per the `[peer_groups.<name>]` table below. |
| `hold_time` | live (effective next session) | Negotiated in OPEN. On SIGHUP the reconciler rebuilds the session immediately, so the new value is negotiated right away. |
| `min_hold_time` | live (effective next session) | Validates the peer's next OPEN proposal. On SIGHUP the reconciler rebuilds the session immediately; existing sessions are not re-evaluated in place. |
| `send_hold_time` | live (effective next session) | RFC 9687 send hold timer. On SIGHUP it is classified as a runtime-neighbor change, so the reconciler rebuilds the session immediately; the replacement per-peer writer captures the new value (including 0 = disable) when its TCP connection is established. |
| `slow_peer_threshold_pct` | live (session reset) | Slow-peer detection backlog threshold, percent of the outbound writer buffer. Captured into the session's transport config; on SIGHUP the reconciler rebuilds the session immediately, so the new value applies right away. Annotated "session reset: session re-establish" by `rustbgpd --diff`. |
| `slow_peer_duration` | live (session reset) | Seconds the backlog must persist before the slow-peer flag raises; 0 disables detection. Same capture and session-rebuild semantics as the threshold. |
| `slow_peer_isolation` | live (session reset) | Move a flagged-slow peer to the per-peer update path. Same capture and session-rebuild semantics as the threshold. |
| `fast_external_failover` | live | Fast external failover opt-out. Hot-applied in place: the peer manager reads it when the next interface-down event arrives, so no session is reset. |
| `max_prefixes` | live | Threshold re-evaluated on every received UPDATE. Lowering it below the current count does not enforce on apply; the next received UPDATE trips it. |
| `max_prefixes_ipv4_unicast` | live | Per-family IPv4-unicast inbound cap (ADR-0108), independent of `max_prefixes`. Lowering it below the current count closes the session immediately under `shutdown`. Under `block`, existing prefixes stay installed. Blocking starts when the peer next announces a new prefix while the family is full. |
| `max_prefixes_ipv6_unicast` | live | IPv6-unicast sibling of `max_prefixes_ipv4_unicast` (ADR-0108). |
| `max_prefixes_received_ipv4_unicast` | live | Pre-policy IPv4-unicast received-prefix cap (ADR-0108 amendment), enforced independently of the accepted-route caps. Lowering below the announced count enforces immediately. Adding the cap to an Established session starts tracking rejected identities and requests a plain route refresh for the family so already-rejected announcements are recounted; the rejected routes that `retain_pre_policy` or `[rpki] local_revalidation` keeps count at once (the latter keeps only those another validation outcome would admit; if the edit also changes the import policy, those the new policy still keeps). With `max_prefix_action = "shutdown"`, a cap below that count closes the session at the change, with or without route refresh. For other rejected routes and without negotiated route refresh, the count is exact only for announcements after the change (logged). Removing the cap drops the tracked rejected identities and the `*_received` metric scope. |
| `max_prefixes_received_ipv6_unicast` | live | IPv6-unicast sibling of `max_prefixes_received_ipv4_unicast`. |
| `max_prefixes_l3vpn_ipv4_unicast` | live | Per-family VPN-IPv4 inbound cap, enforced independently of the aggregate and every other family. Hot-applied in place: lowering below the family's current count enforces immediately under `shutdown`; removing the cap drops its metric scope. |
| `max_prefixes_l3vpn_ipv6_unicast` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_ipv4_labeled_unicast` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_ipv6_labeled_unicast` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_l2vpn_evpn` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_ipv4_flowspec` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_ipv6_flowspec` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_rtc` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for its own family. |
| `max_prefixes_linkstate` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for BGP-LS only. |
| `max_prefixes_linkstate_vpn` | live | Same as `max_prefixes_l3vpn_ipv4_unicast`, for BGP-LS VPN only. |
| `max_prefix_action` | live | Hot-applied; the new action governs the next evaluation. Leaving `block` clears its episodes and requests one route refresh per affected family; without that capability, peer reannouncement or reset is required. Changing it to `warning` does the same for a family that had a path ID over `add_path.receive_max`, unless the session keeps all its routes. Switching to `shutdown` re-evaluates every per-family bound and `add_path.receive_max` immediately (an over-limit family or prefix tears the session down at once; see [Add-Path](configuration.md#add-path-rfc-7911) for paths and a policy change in the same edit). Switching to `block` never prunes: a family already above its bound simply withholds net-new prefixes until usage falls back under. |
| `max_prefix_warning_percent` | live | Hot-applied; the threshold is re-evaluated immediately and each scope's once-per-crossing latch re-arms from the new value. |
| `max_prefixes_out_ipv4_unicast` | live | RIB-owned outbound capacity (ADR-0113). Applies without touching the session. Adding or lowering is accepted only when the peer currently advertises at or below the candidate: an over-limit family rejects the whole edit (a generation-route SIGHUP abandons the reload; a config transaction fails its precondition) and leaves the running maxima, admission state, Adj-RIB-Out, and wire state untouched — lowering is not an implicit pruning policy. A session that establishes, or is still being sent its initial table, while the edit is being applied takes the new maximum too; if it was already sent more, the edit still succeeds, and the session keeps those prefixes while net-new ones are withheld. On the sequential route (the edit carried with TCP-AO rotation or a listener MD5/GTSM edit), the check runs after those steps: an over-limit family leaves the maxima untouched, reconciles the listener with the partial runtime's inventory (the pre-reload set here, since no earlier step moved it), and settles a known-partial receipt without claiming the listener change applied. A raise or removal sends nothing if the peer is up to date and the limit withheld nothing. Otherwise rustbgpd may resend that family. Pending recovery continues. Commit-confirmed transactions may only tighten, because their automatic undo only loosens. |
| `max_prefixes_out_ipv6_unicast` | live | IPv6-unicast sibling of `max_prefixes_out_ipv4_unicast`. |
| `max_prefix_restart_seconds` | live | Manager-owned hold-down policy. A successful value change hot-applies without touching the session and reschedules any armed countdown to now + the new duration (the superseded deadline never fires); removing the value cancels the countdown; a rejected change preserves it untouched. The field does not retroactively arm an indefinitely latched peer. A reload that replaces a latched peer's session cancels its armed countdown, leaving it latched until an explicit enable; a rolled-back reload puts the countdown back with its original deadline. |
| `md5_password` | live (effective next session) | **TCP-MD5 keys are per-socket.** On SIGHUP the reconciler rebuilds the session immediately, so the new key is installed on the rebuilt socket right away. |
| `tcp_ao` | live (ordered rotation generations) / otherwise restart-required | SIGHUP can append non-preferred successor MKTs, then on a later SIGHUP select an already-installed successor as local RNext. Selection is one-shot observed across the affected protected-session cohort; predecessor deprecation metadata commits in that same immutable generation only after verified successor traffic increases beyond each affected socket's baseline. A later SIGHUP may delete only deprecated, unselected MKTs while preserving the exact owner set, survivor order, key definitions, and selected key. Adding and selecting together, setting Current, key edits/reordering, non-deprecated/selected-key deletion, or owner changes are rejected/pinned. When a neighbor's `tcp_ao` edit is pinned, its `md5_password`, `peer_group` and `tcp_mss`, and the peer-group and policy definitions it references, also keep their live values; its other edited fields still apply by their own class on the same reload. Runtime config transactions remain conservatively restart-required because they do not run the SIGHUP coordinator. |
| `bfd` | reload-applied | SIGHUP adds, removes, enables, or disables the member's BFD session, including the first BFD session after startup. New sockets are prepared before peer changes; the actor acknowledges the new session set before the runtime snapshot advances. Strict mode can withhold BGP until BFD is Up or the peer reports remote `AdminDown`. A runtime neighbor create or delete registers or removes the session its own or peer-group `bfd` resolves to; the first session in a socket family opens that family before the peer is added. A session that cannot be derived (for example, its interface scope no longer resolves) or a family that cannot open rejects the create with no effect; if the family open is unacknowledged, the create reports an ambiguous outcome and BFD is fenced as after an uncertain reload. A strict member is withheld until its BFD session is Up or the peer reports remote `AdminDown`. Config transactions that change BFD membership are rejected (apply them through SIGHUP). |
| `tcp_mss` | restart-required | `TCP_MAXSEG` is installed when sockets are created. Active opens use the neighbor's effective value; each bound passive listener socket carries the smallest effective value across resolved static neighbors of its own address family, and every accepted child inherits its family's clamp. A family whose resolved static neighbors set no clamp is left unclamped, so an IPv4 tunnel constraint no longer down-clamps IPv6 sessions. SIGHUP keeps the startup values. |
| `ttl_security` | live (effective next session) | On SIGHUP the reconciler rebuilds the static session and replaces the listener selector; GTSM takes effect on the replacement TCP connection. |
| `ttl_security_hops` | live (effective next session) | Use SIGHUP to change the effective GTSM distance. The daemon rebuilds the static session and replaces the listener's inbound minimum. Config transactions cannot update the listener; no daemon restart is needed. |
| `families` | live (effective next session) | Address families to negotiate in OPEN. On SIGHUP the reconciler rebuilds the session immediately to negotiate the new set. |
| `required_families` | live (effective next session) | OPEN-time minimum negotiated family set. Static peers are rebuilt; accepted dynamic sessions keep their running config until reconnect unless a committed config transaction bounces the affected enabled range after persistence. |
| `graceful_restart` | live (effective next session) | GR capability advertised in OPEN. On SIGHUP the reconciler rebuilds the session immediately; route retention follows the [session-establishment caveat](#session-establishment-caveat). |
| `gr_restart_time` | live (effective next session) | Advertised in GR capability. On SIGHUP the reconciler rebuilds the session immediately to advertise the new value. |
| `gr_peer_restart_time_max` | live | Local-only cap on the received GR Restart Time. Hot-applied in place; the new value governs the next GR peer-down event and never changes the OPEN capability. |
| `gr_stale_routes_time` | live | Used by the local stale-route reaper for received GR routes. Hot-applied in place; the new value governs the next GR peer-down event. |
| `gr_eor_grace_time` | live | Planned-restart End-of-RIB grace window. Read only when a marker-backed restart starts, so a reload stores the value for the next planned restart and never changes a window already running. No session reset. |
| `llgr_stale_time` | live (effective next session) | RFC 9494 LLGR capability stale time. On SIGHUP the reconciler rebuilds the session immediately to advertise the new value. |
| `local_address` | live (effective next session) | Changing the source resets the static session. SIGHUP can add or remove an explicit address in place when it matches the effective `[global].listen_addresses` source. A [config transaction](#transaction-overlay) still resets the peer for that edit. |
| `local_asn` | live (effective next session) | Per-neighbor local ASN override (eBGP-only; `AS_PATH` behavior selected by `local_asn_mode`). On SIGHUP or through the API, changing the effective value classifies as a session reset (OPEN renegotiation) and rebuilds only the affected neighbor(s). To replace it with an export policy that uses `prepend as self`, reload twice: first remove `local_asn`, then change the policy. A reload that does both is refused while a session still runs with the old AS. This includes accepted dynamic members until they reconnect. |
| `local_asn_mode` | live (effective next session) | How `local_asn` modifies `AS_PATH` on send and receive (`"replace"`, `"keep-global"`, or `"prepend-both"`). Changing the effective mode rebuilds only that static session (accepted dynamic members keep their running mode until reconnect). Annotated "session reset: OPEN renegotiation" by `rustbgpd --diff`. |
| `allow_own_as` | live (effective next session) | How often our own AS may appear in a received `AS_PATH`. Changing the effective value rebuilds only that static session, so the peer sends its routes again and refused ones get a new check (accepted dynamic members keep their running value until reconnect). Writing the default 0 changes nothing. |
| `as_override` | live (effective next session) | Whether our AS takes the place of the neighbor's in exported paths (eBGP only). Changing the effective value rebuilds only that static session, which gets its routes again with the new path (accepted dynamic members keep their running value until reconnect). Writing the default `false` changes nothing. |
| `remote_port` | live (effective next session) | TCP port to dial. Changing the effective value rebuilds only that static session. Writing the default 179 changes nothing. Dynamic members are never dialed. |
| `passive` | live (effective next session) | Only accept the neighbor's connection. Changing the effective value rebuilds only that static session. Writing the default `false` changes nothing. Dynamic members are never dialed. |
| `connect_retry_time` | live (effective next session) | First wait before another attempt to connect. Changing the effective value rebuilds only that static session. Writing the default 5 changes nothing. |
| `local_ipv6_nexthop` | live | Used on outbound advertisements; new value applied on next route emission. An eBGP session (not a route-server client) that established with no IPv6 next hop and withheld the IPv6 unicast family exports the family once a reloaded value supplies one: the RIB sends that session its full IPv6 unicast table and an End-of-RIB, without a session reset. Removing the value later keeps the family, and the exact-export preflight refuses each IPv6 route (`missing_ipv6_next_hop`). |
| `route_reflector_client` | live (effective next session), except a derived RR mode | RFC 4456 RR-client flag affects iBGP best-path and reflection behavior. Registered with the RIB manager at session establishment; on SIGHUP the reconciler rebuilds the session and re-advertises under the new flag. With an explicit `[global].cluster_id`, that is all. When `cluster_id` is unset and this flag adds the first RR client, the derived cluster id changes too: the RIB fixes its reflection mode at startup, so the reload keeps the running mode, reports `cluster_id (derived)` as restart-required on every reload; runtime edits that would derive it are refused with `FAILED_PRECONDITION`. Further RR clients added while that restart is pending are accepted but do not reflect until the restart. Set `cluster_id` explicitly at boot to make the mode live. Route withdrawal and GR retention follow the [session-establishment caveat](#session-establishment-caveat). Annotated "session reset: session re-establish" by `rustbgpd --diff`. |
| `orr_vantage` | live (effective next session) | RFC 9107 ORR vantage point (the client's IGP location as a BGP-LS topology node), or `"peer_address"` for the peer's own peering address. Resolved to a concrete address during neighbor resolution and registered with the RIB manager at session establishment; on SIGHUP the reconciler rebuilds the session so the new vantage applies right away. Drives the vantage registry, cached SPF state, per-vantage best-path selection, and `rbgp orr` status. |
| `route_server_client` | live (effective next session) | Transparent RS-client behavior on egress. Bound at session establishment; on SIGHUP the reconciler rebuilds the session so the new mode applies right away. |
| `send_non_transitive_extended_communities` | live (effective next session) | Plain-eBGP opt-in for exporting non-transitive Extended Communities. SIGHUP rebuilds the session and the replacement export profile applies the value to the next advertisement; iBGP and route-server-client sessions remain preserving. |
| `per_client_best` | live (effective next session) | RFC 7947 §2.3.2 per-client best-path selection mode. Registered with the RIB manager at session establishment (like `orr_vantage`); on SIGHUP the reconciler rebuilds the session so the new mode applies right away. |
| `next_hop_ownership` | live (effective next session) | ADR-0107 pre-policy `NEXT_HOP` ownership enforcement for route-server clients (RFC 7948 §4.8). Bound at session establishment; on SIGHUP the reconciler rebuilds the session so the new mode applies right away. Annotated "session reset: session re-establish" by `rustbgpd --diff`. |
| `interpret_rfc1997` | live (effective next session) | RFC 1997 `NO_EXPORT` egress enforcement, and `NO_ADVERTISE` between route-server clients (derived default: `true` unless `route_server_client` is set). Same session-re-establish bucket as `next_hop_ownership`. |
| `accept_origin_validation_state` | live (effective next session) | Default `false` strips RFC 8097 Origin Validation State communities on ordinary eBGP before import policy and RIB insertion. With `true`, as on iBGP, only the greatest defined state survives. Route-server clients preserve all states. Same session-re-establish bucket as `next_hop_ownership`. |
| `rs_control_communities` | live (effective next session) | RFC 7947 §2.3.2 / RFC 8195 route-server control-community enforcement (derived default: `true` when `route_server_client` is set). Same session-re-establish bucket as `next_hop_ownership`. |
| `role` | live (effective next session) | RFC 9234 BGP Role capability — advertised in OPEN. Compatibility check + NOTIFICATION 2/11 enforcement happen at OPEN time, so role changes require a session bounce to renegotiate. The §5 OTC procedures (driven by the local role) re-evaluate against the next received/emitted UPDATE. |
| `strict_role` | live (effective next session) | Strict-mode toggle. On SIGHUP the reconciler rebuilds the session immediately and applies the new requirement to OPEN negotiation. |
| `prefix_orf_receive` | live (effective next session) | RFC 5291/5292 Address-Prefix ORF receive capability — advertised in OPEN. Like `add_path`/`role`, a toggle is reconciled by the ReconcilePeers delete/re-add path and takes effect on the next session; an established session keeps whatever ORF it negotiated. Reported by `describe_neighbor_changes`; a transaction-model edit is a supported `[[neighbors]] modify`. |
| `disable_ipv4_unicast` | live (effective next session) | IPv6-only peering: drops IPv4 unicast from the advertised MultiProtocol capability and suppresses the RFC 4760 §8 implicit-IPv4 fallback — both OPEN-time properties, so a toggle takes effect on the next session. Rejected at load when the effective `families` resolve to `ipv4_unicast` only. |
| `link_local_next_hop` | live (effective next session) | Experimental Link-Local Next Hop capability 77, advertised in OPEN. A toggle is reconciled by the ReconcilePeers delete/re-add path and takes effect on the next session. Rejected at load unless the neighbor is interface-bound IPv6 link-local. |
| `remove_private_as` | live | When a generation also changes export policy, new advertisements wait for both the policy and the export settings (`remove_private_as`, `local_ipv6_nexthop`). Already queued updates use the prior settings. The background refresher re-emits advertised routes and waits for up to eight replays at once. |
| `retain_pre_policy` | live | SIGHUP applies the change in place. A [static-neighbor transaction](#neighbor-fields-that-keep-the-session) resets the session. Turned on for a connected peer, the kept routes are complete once a route refresh with an end marker (RFC 7313) has re-sent them, which the daemon requests, or after the session resets. Until then import policy changes use Route Refresh. Turned off, the kept routes are freed after any re-evaluation still under way. See [the setting](configuration.md#keep-pre-policy-routes-retain_pre_policy). |
| `discard_path_attributes` | live (purge session reset) | Effective-list changes purge-reset the primary and any inbound collision candidate before rebuilding the static peer. Ordinary GR retention is bypassed: Cease/4 is sent normally, or RFC 8538 Cease/9 wraps Administrative Reset when Notification GR is negotiated. Previously accepted routes disappear before the replacement session can relearn them. None and an explicit empty list are effective-equivalent. |
| `add_path` | live (effective next session) | RFC 7911 Add-Path send/receive modes and experimental Paths-Limit `receive_max` are negotiated in OPEN. On SIGHUP the reconciler rebuilds the session immediately; a lowered receive cap starts with fresh path accounting on the replacement session. |
| `log_level` | live | SIGHUP updates tracing for running and new sessions. The peer level can add events but cannot silence events enabled by `RUST_LOG`. A config transaction saves an edit, but it takes effect at the next SIGHUP or restart. Changing `RUST_LOG`, including its span directives, requires a restart. |
| `import_policy` | live | Inline import statements. An Established peer must have negotiated Route Refresh, or keep all its routes under `retain_pre_policy`, to accept a changed chain; otherwise disable the neighbor (withdrawing its routes), apply the edit, then enable it. If it keeps its routes and just came back by graceful restart, wait for its End-of-RIB and try again. See [Import replay and graceful restart](#import-replay-and-graceful-restart) for disconnect behavior. When `[global] ebgp_requires_policy` is on, a transition between explicit policy and the ADR-0112 reserved deny requires Route Refresh qualification before any peer is modified. An Established peer without the capability, or a down peer with GR/LLGR-retained routes, rejects the whole transition. |
| `export_policy` | live | Inline export statements; re-evaluated against the Adj-RIB-Out on next distribution. |
| `import_policy_chain` | live | Named-chain reference; same re-evaluation behavior, including the Route Refresh and policy-presence qualifications above. |
| `export_policy_chain` | live | Named-chain reference; same re-evaluation behavior. |
| `conditional_advertisements` | live (generation route only) | Attached `[policy.conditional_advertisements]` names (ADR-0137). An attachment edit commits with the reload generation without a session reset; the neighbor's Adj-RIB-Out is re-evaluated through the gate and its update-group membership follows. The sequential route rejects a candidate that changes an attachment; reload it separately. |
| `route_flap_dampening` | live (disabled-only schema) | Optional alpha override. Effective eligible enablement is refused until runtime integration exists. Accepted edits preserve the config snapshot without a session reset; no route behavior changes. |

### Import replay and graceful restart

**Dynamic neighbors that are already down.** When a reload, peer-group
edit or configuration transaction commits a change to a dynamic neighbor's
effective import policy, rustbgpd withdraws the routes it kept from that
neighbor under Graceful Restart or Long-Lived Graceful Restart. This
includes routes the new policy would still permit. An unchanged import
policy leaves the routes and their deadlines alone.

Changing the contents of a dataset used by the effective import policy
counts as an import change. A down static neighbor with stale routes
blocks an in-place change of that dataset before publication. When the
reload also [installs the chains again](#policy), its stale
routes are withdrawn, as for any import policy change. A retained dynamic neighbor
does not: rustbgpd withdraws its old routes only if the generation commits.
A rollback, unchanged contents or an export-only reference leaves them alone.
A dynamic member that was connected during the change and could have accepted
routes under the discarded policy is different: rollback withdraws those
retained routes. While the session's disconnect notice is still queued, the
member is still on the active roster. If the dataset preflight refuses the
reload, nothing changes. Retry after the member leaves that roster.

For an accept-any range (`remote_asn = 0`), the import policy at acceptance
includes the external `honor_blackhole` and `honor_graceful_shutdown` rules
when enabled. Learning the local ASN in OPEN does not replace that policy:
the client stays external until its session ends, so an unrelated reload keeps
those rules and a later honor change reaches it. That change skips the
sessions of static iBGP neighbors and of ranges whose `remote_asn` is the
local ASN. For retained routes,
rustbgpd compares the new rules with the policy the session actually
used. Changing the range for future connections does not by itself
install those rules on a live session. If the change makes the client internal
or external, a reconnect under Graceful Restart is refused until the old
session ends, and the next one gets the new rules. Routes kept in between keep
their attributes until the client announces them again or End-of-RIB removes
them.

If the neighbor reconnects during the change, routes it announces under
the new policy survive the withdrawal, even if it disconnects again before
commit. If rustbgpd cannot distinguish the old routes from the new ones
or confirm their withdrawal, it reports the change as unconfirmed. Check
the affected routes and `dynamic_neighbors.retained` in `rbgp doctor`.
A policy edit that leaves the daemon running retries an unconfirmed
withdrawal at the next import commit. An [honor change](#honor-knob-partial-apply)
reports `known_partial` and retries on the next sequential SIGHUP if the
peer manager answers but cannot confirm the withdrawal. Losing the peer
manager's reply stops the daemon for recovery. So does an unconfirmed
withdrawal at generation commit, during final SIGHUP snapshot adoption,
after a configuration transaction has persisted, or on a configuration
transaction rollback. Restart the daemon before making another change in
those cases.

After an import policy change, the peer must replay its routes under the new
chain. This includes catalog and named-set edits that change the peer's
effective import policy. If the connection drops before replay finishes,
rustbgpd withdraws routes from **every family on that peer**, even if only one
family still owes a replay. It withdraws on disconnect if the change already
committed, or at commit if the connection dropped first. The same rule applies
when the session was already ending and did not accept the refresh request. A
missed state query alone does not defer the request: the daemon asks the
session anyway. When it withdraws on disconnect, it logs one `graceful restart
withheld` line at `info` that names the peer and what each family still owed.

If a static neighbor reconnects by Graceful Restart before a configuration
transaction commits, either side can open the new connection while the old
one still owes a replay. At commit, rustbgpd waits for confirmation that it
withdrew the old connection's retained routes. Routes announced on the new
connection keep their deadlines, even if it drops again. If an earlier
withdrawal is still unconfirmed and a new transaction supersedes an import
change staged after that second drop, the next commit can prematurely
withdraw routes learned between the two drops. If retained unicast routes
share the restart with VPN or other families whose supplier cannot be
verified, rustbgpd reports the selective withdrawal as unconfirmed. An
unconfirmed withdrawal after persistence requires a restart.

Rollback changes the import policy again. If the peer could have sent routes
under the discarded policy, rustbgpd withdraws its retained routes or, on
a live connection, requires a fresh replay under the restored policy. A
disconnect before that replay finishes withdraws the routes even if the peer
was quiet throughout the edit. If the peer stayed down from before the change
through rollback, its retained routes keep their original expiry time.
Rollback does not cancel a withdrawal still due from an earlier commit.

With Enhanced Route Refresh, each affected family needs a refresh window
opened under the new chain. The window closes at End-of-RIB-Refresh or when
the five-minute timeout sweeps routes the peer did not resend.
If a Graceful Restart peer never sends End-of-RIB, the replay window
cannot open. After either a commit or a rollback, the next disconnect
withdraws its routes; that replay requirement ends with the connection.

Basic Route Refresh has no end marker. For each affected family, rustbgpd
waits five minutes from the time it writes the refresh request to the peer.
If the policy refresh was deferred, a request written when the session
regains its RIB registration also starts that family's window.
A drop inside that window withdraws the peer's routes. Afterward, ordinary
GR/LLGR retention resumes unless the peer sent **no UPDATE for a family**
within its window and that family still has routes. In that case rustbgpd
logs the silent family and withdraws on disconnect. A later change to the
import policy needs a new refresh and starts a new window. The basic window
assumes replay finished; an Enhanced Route Refresh timeout instead removes
routes the peer did not resend. Neither obligation carries to a new connection.

### Interface-only neighbors

An `[[neighbors]]` entry with `interface` and no `address`
([ADR-0142](../adr/0142-interface-only-unnumbered-neighbors.md)) is keyed by
its interface. SIGHUP, config transactions and the neighbor and peer-group
RPCs add, delete and edit these neighbors without a restart. A SIGHUP carries
the change as one owned generation; a candidate that would take the
sequential route is rejected. A transaction stages the full candidate, and
nothing happens until the commit. `AddNeighbor` and `DeleteNeighbor` select
the neighbor by an empty address and its `interface`, and a `SetPeerGroup`
edit reaches its members as a reload does (see the
[API reference](api.md#interface-only-neighbors)).

The peer manager then brings each interface's state in line with the running
configuration:

| Change | Effect |
|---|---|
| Neighbor added | Discovery starts on the interface. Adding the first interface-only neighbor also starts the discovery actor. A peer is created once an address is learned, as at startup. |
| Neighbor deleted | Its session ends, its Adj-RIB-In (including retained Graceful Restart and LLGR routes) is purged, and its RIB identity is released. This also releases the learned address it held or reserved, so another neighbor may take that address. Discovery stops on the interface, after a final Router Advertisement with lifetime 0 when it was advertising, and its `peer="interface:<name>"` metric series, including `bgp_unnumbered_*`, are removed, bound or not. Deleting the last interface-only neighbor stops the discovery actor and closes its raw sockets. |
| Session settings edited, directly or through the peer group (`remote_asn`, including `"external"`/`"internal"`, `peer_group` membership, timers, families, `admin_down`, max-prefix settings, and so on) | A bound peer is rebound at once to the same learned address under the new settings, including an address learned from an inbound connection. This resets the session and keeps the neighbor's RIB identity and a max-prefix shutdown. A changed `admin_down` takes effect; otherwise an operator's enable or disable is kept, as for a static neighbor. An unbound neighbor uses the new settings when it next binds. `rustbgpd --diff` counts the neighbor as a session reset. |
| `description` | Live; the session is kept, also in a config transaction. |
| `ttl_security`, directly or through the peer group | A session-settings edit, rebound as above. When the change gives an interface-only neighbor GTSM, the IPv6 listener's outbound Hop Limit is raised to 255 before the neighbor can bind, so an RA-silent GTSM peer that dials in is learned. It is never lowered. A deleted or rebound neighbor's listener selector is removed after its peer. |
| Policy-only edit (`import_policy*`, `export_policy*`, policy definitions) | Live, as for a static neighbor; the session is kept. A config transaction applies it to the bound peer through the live-policy executor, which restores the prior chains if persistence fails. |
| `tcp_mss`, directly or through the peer group | restart-required. SIGHUP keeps the running neighbor for this reload, with its running peer group if the reload removes that group, and logs an `ERROR`. A new neighbor that would take a clamp, its own or a new group's, is held until restart. `rustbgpd --diff` reports it with the other `tcp_mss` changes and routes the rest of the reload as SIGHUP applies it; a config transaction rejects it. |

If a SIGHUP changes both session settings and policy, the old session uses
its prior policy and dataset contents until the rebind. Other neighbors
using the same datasets see the new contents without a reset.

Neighbors whose settings did not change keep their sessions.

These changes are refused before any effect, with the running configuration
kept:

- Adding the first interface-only neighbor when the daemon lacks
  `CAP_NET_RAW` (the error names it) or the link monitor is not running.
- Adding a static link-local neighbor at an interface-only neighbor's
  learned endpoint, its address on the same interface, bound or still
  reserved. The error is `duplicate_link_local_address` and names the
  interface. Delete that neighbor in an earlier change first.
- Adding a static link-local neighbor at an address a learned endpoint holds
  while a BMP collector refuses identity conflicts (`bmp_identity_conflict`).
- Giving neighbors that share a link-local address BFD, TCP MD5 or TCP-AO;
  the error names the feature. Differing GTSM policies or `log_level` values
  are also refused when the sharing set includes a static neighbor.
  Interface-only neighbors sharing an address may differ in GTSM and
  `log_level` because those settings use their interface-scoped identities.

A SIGHUP checks them before its first effect, including an outbound prefix
maximum or listener authentication change, and discovery cannot bind a
static link-local address of the new configuration until the reload has
applied. A config transaction
checks them when it plans and again when it stages the snapshot.
`AddNeighbor` checks them before it changes the running configuration and
returns `FAILED_PRECONDITION`. `AddNeighbor` also returns `FAILED_PRECONDITION`
naming the covering range when the address falls in a `[[dynamic_neighbors]]`
range whose peer group applies `md5_password` or `ttl_security` on the
startup-pinned BGP listener; add such neighbors through the config file and
SIGHUP instead.

`[global.unnumbered]` stays restart-required (see `[global]`).

## `[peer_groups.<name>]`

Peer-group fields mirror `[[neighbors]]` minus the identity triple
(`address`, `interface`, `remote_asn`), `description`, `peer_group`, and
TCP-AO; `conditional_advertisements` is inherited by static members only.
Inheritance is resolved at
each reconcile. Neighbor-level policy fields override inherited peer-group
policy fields. TCP-AO is never inherited: static neighbors and dynamic ranges
configure their keyring directly.

For the rows below, "Same as neighbor" applies to inheriting static members.
Session-shaping changes rebuild those members on SIGHUP. Accepted dynamic
members keep their running session settings until reconnect, except for the
explicit `discard_path_attributes` purge described below. A committed config
transaction can reset enabled dynamic members after persistence; see the
[transaction overlay](#transaction-overlay).

An all-hot group change applies inherited runtime knobs to accepted dynamic
members in place, both through targeted peer-group RPCs and SIGHUP. This includes
inbound prefix limits, local GR helper timers, and export next-hop/private-AS
knobs. SIGHUP captures each member's live prior for generation compensation;
a lost acknowledgement or uncertain restoration fences the reload. Inheritance
uses the group that accepted the dynamic member, and preserves its session
identity, interface, learned ASN and administrative state. A member that is
held down takes such a SIGHUP edit too: it reports the new settings, but the
hold time of its last session until it reconnects. While that hold time
differs from the group's, the import policy and any prefix limits changed with
it wait for the reconnect.

If the group changes settings that require a new session, an accepted dynamic
member keeps its running import and export policies and their dataset contents
until reconnect. Later reloads still compare against the running session.
Restoring just the original hold time does not release a policy while
inbound prefix limits, their action, `local_ipv6_nexthop` or
`remove_private_as` are still pending. The policy can move when the settings
match again, an all-hot edit installs the pending settings with it, or the
peer reconnects.
RIB-owned outbound prefix maxima and manager-owned max-prefix restart scheduling
still update separately. Dynamic members use their peer group's `log_level`
unless a static neighbor's level is still active at that address after a
transaction deletes the neighbor.

The group edit that makes the settings match again also installs the group's
current policies. An edit that writes out a value the member already runs, such
as the default `hold_time`, does not defer its policies.

| Field | Class | Notes |
|---|---|---|
| `admin_down` | live | Same as neighbor for inheriting static members. `true` is rejected on a group referenced by `[[dynamic_neighbors]]`. |
| `admin_down_reason` | live | Same as neighbor. |
| `hold_time` | live (effective next session) | Same as neighbor. |
| `min_hold_time` | live (effective next session) | Same as neighbor; static members are rebuilt, while accepted dynamic members follow the group caveat above. |
| `send_hold_time` | live (effective next session) | Same as neighbor. |
| `slow_peer_threshold_pct` | live (session reset) | Same as neighbor; a group slow_peer edit is never all-hot, so static members are session-reshaped via the conservative fallback. |
| `slow_peer_duration` | live (session reset) | Same as neighbor; same conservative-reshape fallback as the threshold. |
| `slow_peer_isolation` | live (session reset) | Same as neighbor; same conservative-reshape fallback as the threshold. |
| `fast_external_failover` | live | Same as neighbor. Config-file-only, so the sequential route rejects a change to it alongside a TCP-AO or listener edit (see above). |
| `max_prefixes` | live | Same as neighbor. |
| `max_prefixes_ipv4_unicast` | live | Same as neighbor; per-family ADR-0108 cap inherited by group members. |
| `max_prefixes_ipv6_unicast` | live | Same as neighbor. |
| `max_prefixes_received_ipv4_unicast` | live | Same as neighbor; pre-policy received cap inherited by group members. |
| `max_prefixes_received_ipv6_unicast` | live | Same as neighbor. |
| `max_prefixes_l3vpn_ipv4_unicast` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_l3vpn_ipv6_unicast` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_ipv4_labeled_unicast` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_ipv6_labeled_unicast` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_l2vpn_evpn` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_ipv4_flowspec` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_ipv6_flowspec` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_rtc` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_linkstate` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_linkstate_vpn` | live | Same as neighbor; inherited by group members. |
| `max_prefix_action` | live | Same as neighbor; inherited by group members. |
| `max_prefix_warning_percent` | live | Same as neighbor; inherited by group members. |
| `max_prefixes_out_ipv4_unicast` | live | Same maxima semantics as neighbor, evaluated by effective value: one over-limit member — static or accepted dynamic — rejects a group-wide lowering before any sibling changes. An all-`live` group edit swaps the maximum in place on every inheriting member, static and dynamic, without touching a session; a change set that also moves a session-reset field reshapes static members as before. Down children inherit the committed value when they reconnect. |
| `max_prefixes_out_ipv6_unicast` | live | IPv6-unicast sibling of `max_prefixes_out_ipv4_unicast`. |
| `max_prefix_restart_seconds` | live | Inherited by group members. An all-`live` group edit applies in place to static and dynamic members without bouncing them; a mixed change set reshapes static members and manager-syncs dynamic ones. Committed config transactions also bounce enabled dynamic sessions; disabled dynamic peers retain admin state and adopt the new duration. An armed countdown reschedules to now + the new duration; removing the duration cancels it. |
| `md5_password` | live (effective next session) | SIGHUP rebuilds static members that inherit the changed password. For dynamic ranges it replaces the listener key; already accepted sockets keep the old key until reconnect. |
| `bfd` | reload-applied | SIGHUP reconciles inherited BFD for static members. A neighbor's own `bfd` block still overrides its group. Config transactions do not change attachments. |
| `tcp_mss` | restart-required | Inherited by static group members and included in the passive-listener minimum for the member's own address family only after resolution. Groups referenced by dynamic-neighbor ranges cannot set it. |
| `ttl_security` | live (effective next session) | |
| `ttl_security_hops` | live (effective next session) | Same as neighbor; changes to a dynamic range's listener selector require SIGHUP. |
| `families` | live (effective next session) | |
| `required_families` | live (static session reset; dynamic next reconnect) | Non-empty neighbor value overrides; empty/absent inherits. A committed config transaction classifies the effective change as `SessionReshape` and bounces affected enabled dynamic ranges after persistence. |
| `graceful_restart` | live (effective next session) | |
| `gr_restart_time` | live (effective next session) | |
| `gr_peer_restart_time_max` | live | Inherited local helper cap. An all-`live` SIGHUP or targeted peer-group RPC swaps the cap in place on static and dynamic members alike; a change set that also moves a session-reset field rebuilds static members and leaves accepted dynamic members on their running cap until reconnect. A committed config transaction follows the transaction-overlay behavior above and bounces enabled dynamic members. |
| `gr_stale_routes_time` | live | |
| `gr_eor_grace_time` | live | Inherited by static members only; dynamic members never take part in a planned restart. Config-file-only: `SetPeerGroup` does not carry it, and the sequential route rejects a candidate that changes it (see above). |
| `llgr_stale_time` | live (effective next session) | |
| `local_address` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective source changes, while accepted dynamic members adopt the new address on reconnect. |
| `local_asn` | live (effective next session) | Same as neighbor; static members are rebuilt, while accepted dynamic members adopt the new local ASN on reconnect. |
| `local_asn_mode` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective mode changes, while accepted dynamic members adopt the new mode on reconnect. |
| `allow_own_as` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective value changes, while accepted dynamic members adopt the new value on reconnect. |
| `as_override` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective value changes, while accepted dynamic members adopt the new value on reconnect. |
| `remote_port` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective value changes. |
| `passive` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective value changes. |
| `connect_retry_time` | live (effective next session) | Same as neighbor; static members are rebuilt when the effective value changes. |
| `local_ipv6_nexthop` | live | |
| `route_reflector_client` | live (effective next session), except a derived RR mode | Same as neighbor; a toggle session-resets the inheriting static members. A first client behind a derived `cluster_id` keeps the running RR mode and reports `cluster_id (derived)` as restart-required; runtime edits that would derive it are refused, and further clients added while the restart is pending are accepted but do not reflect until it happens. |
| `orr_vantage` | live (effective next session) | Inherited RFC 9107 vantage; same semantics as the neighbor field. `"peer_address"` on a group backing a `[[dynamic_neighbors]]` range gives every accepted peer its own vantage. |
| `route_server_client` | live (effective next session) | |
| `send_non_transitive_extended_communities` | live (effective next session) | Inherited plain-eBGP export opt-in; same session-rebuild semantics as the neighbor field. |
| `per_client_best` | live (effective next session) | Inherited per-client best-path mode; same semantics as the neighbor field. |
| `next_hop_ownership` | live (effective next session) | Inherited ADR-0107 ownership enforcement; same semantics as the neighbor field. |
| `interpret_rfc1997` | live (effective next session) | Same as neighbor. |
| `accept_origin_validation_state` | live (effective next session) | Inherited RFC 8097 ingress posture; same semantics as the neighbor field. |
| `rs_control_communities` | live (effective next session) | Same as neighbor. |
| `role` | live (effective next session) | |
| `strict_role` | live (effective next session) | |
| `prefix_orf_receive` | live (effective next session) | Group-level ORF toggle is caught by `diff_peer_groups` (whole-record compare) and named by `describe_peer_group_changes`; effective on the inheriting peer's next session. |
| `disable_ipv4_unicast` | live (effective next session) | Group-level IPv6-only toggle; same OPEN-time semantics as the neighbor field, effective on the inheriting peer's next session. |
| `link_local_next_hop` | live (effective next session) | Group-level capability 77 opt-in; same OPEN-time semantics as the neighbor field. Every inheriting neighbor must be interface-bound IPv6 link-local, and dynamic ranges may not use such a group. |
| `remove_private_as` | live | |
| `retain_pre_policy` | live | Same as neighbor; inherited by group members, connected dynamic neighbors included. |
| `discard_path_attributes` | live (purge session reset) | Inherited by route-server clients. Static inheritors are purged and rebuilt. Enabled dynamic inheritors that a configured range [would accept again](#which-dynamic-members-are-reset) are purge-reset in every collision generation and re-accept under the committed group value; a signaling failure is surfaced rather than reported as a clean replacement. Disabled/down dynamic peers take the value on their next accepted connection. |
| `add_path` | live (effective next session) | |
| `log_level` | live | Same as neighbor — inherited per-peer tracing level, replaced on SIGHUP; it reaches the group's running sessions. |
| `import_policy` | live | Inline import statements inherited by peers that do not set their own import policy / chain. |
| `export_policy` | live | Inline export statements inherited by peers that do not set their own export policy / chain. |
| `import_policy_chain` | live | Named-chain reference inherited by peers that do not set their own import policy / chain; inheriting peers take the same ADR-0112 policy-presence qualification. |
| `export_policy_chain` | live | Named-chain reference inherited by peers that do not set their own export policy / chain. |
| `conditional_advertisements` | live (generation route only) | Attached `[policy.conditional_advertisements]` names (ADR-0137) inherited by static members that set no list of their own; dynamic members do not inherit them. An edit commits with the reload generation without a session reset; each inheriting member's Adj-RIB-Out is re-evaluated through the gate. Config-file-only: `SetPeerGroup` keeps the value, and the sequential route rejects a candidate that changes it. |
| `route_flap_dampening` | live (generation route only, disabled-only schema) | Config-file-only alpha override; `SetPeerGroup` preserves it. Effective eligible enablement is refused. Accepted edits adopt with the generation; incompatible sequential edits are rejected. No route behavior changes. |

## `[[dynamic_neighbors]]`

Direct TOML edits are **reload-applied**: on SIGHUP the peer manager swaps the
runtime config snapshot and rebuilds the live inbound-accept matcher, so adding,
removing, or editing a `[[dynamic_neighbors]]` block changes which future
inbound connections are accepted without bouncing existing sessions. Runtime
gRPC CRUD — `rbgp dynamic-neighbor {add,delete}`
(`AddDynamicNeighbor` / `DeleteDynamicNeighbor`) — uses the same reload-applied
matcher-update path: it updates the runtime config snapshot and inbound-accept
matcher, then persists the accepted change back to the TOML. Runtime CRUD and
SIGHUP reload share a coordinator lock, held through the persistence
acknowledgement, so reload sees either the pre-mutation TOML or the committed
post-mutation TOML.

The exception is direct `tcp_ao` on a dynamic range. SIGHUP can append a
non-preferred successor to an unchanged protected prefix owner, then select
that installed successor in a later observation-gated immutable generation.
Adding and selecting together, moving, editing, or reordering protected
owners/keys remains restart-required and pinned. Deletion is live only for
deprecated, unselected MKTs in an otherwise identical owner/key order.
Disjoint unprotected range edits can still reload normally.
Adding TCP-AO to an existing unauthenticated range leaves that range
available without TCP-AO until restart. Its other edits apply at once, so do not
drop GTSM (`ttl_security`) from its peer group in the same edit.

A reload that would replace TCP MD5 with TCP-AO on the range, or on a smaller
range or a static neighbor that the same edit folds into it, is refused without
changing anything: restart directly so these addresses never accept
unauthenticated connections. Until then, every reload of that file is refused,
including its unrelated edits. This differs from a static neighbor, which keeps
its TCP MD5 password until the restart.

| Field | Class | Notes |
|---|---|---|
| `prefix` | reload-applied | Consulted on every inbound TCP accept. |
| `peer_group` | reload-applied | Inheritance resolves when a passive session promotes to a managed peer. |
| `remote_asn` | reload-applied | Checked against the OPEN's `my_as` at promotion. Use SIGHUP to change the ASN on an existing range. A transaction refuses the edit with `effective neighbor inheritance impact`. |
| `description` | reload-applied | Metadata. |
| `bfd` | reload-applied | Adding or removing a range that runs BFD is one sequential SIGHUP. For an added range, the reload opens its BFD socket family before its first effect (failure: rejected, no effect; unacknowledged: fenced); a family opened by a reload that fails later stays open and inert. A removed range's running sessions keep their BFD sessions until they end. Editing `bfd` on an existing range is a BFD member attachment change: the reload generation registers, replaces or removes each running session's single-hop BFD session without a BGP reset, with the generation's preflight and fence. That edit combined with another range change is rejected with its own message. Runtime CRUD carries no `bfd` and cannot delete a range that runs it; config transactions that change a range's `bfd` are rejected. |
| `tcp_ao` | live (ordered rotation generations) / otherwise restart-required | Append-only non-preferred successors install on SIGHUP; a later SIGHUP may select an installed successor and observation-gate predecessor deprecation in the same generation; a still-later SIGHUP may delete deprecated, unselected MKTs without changing the owner or survivor order. Protected owner/auth/key-order edits and non-deprecated/selected-key deletion remain pinned. A pinned keyring edit holds only `tcp_ao`: the range's other edited fields still apply by their own class on the same reload. Runtime CRUD/transactions remain restart-required. |

## `[global]`

The `[global]` section is mostly restart-required because its values
feed daemon-wide subsystems (router-id, listen socket, telemetry sinks)
that are stood up once at startup. Three fields are not restart-required:
`honor_graceful_shutdown`, `honor_blackhole` (with a FIB-discard caveat), and
`dynamic_neighbor_limit`.

A restart-required `[global]` edit is reported by field, with its old and new
value where it can be displayed. gRPC bearer-token and TLS credential file
paths are redacted. The SIGHUP `[global] changed` `ERROR` line carries a
`fields` value such as `router_id: 10.0.0.1 → 10.0.0.9, telemetry.log_format:
json → text`; `rustbgpd --diff` lists each field under `[global] changed` and
in the JSON `global_changes` array; and a config transaction's
`restart_required_sections` (shown by `rbgp config plan` and
`rbgp config diff --history N`) adds one `[global].<field>` name after
`[global]`, without values. Fields reported on
their own terms stay out of that list on every surface: the honor knobs and
`dynamic_neighbor_limit` (hot-applied), the BLACKHOLE FIB discard knobs (their
own `ERROR` and `blackhole_fib_discard_changed`), and `ebgp_requires_policy`
(the RFC 8212 posture line).

| Field | Class | Notes |
|---|---|---|
| root `config_epoch` | restart-required | ADR-0119 semantic epoch. Omission means epoch 1. A SIGHUP reports a changed effective value and pins the complete tuple with the RFC 8212 boolean. Epoch 2 with an omitted boolean resolves to the activated secure default: effective `true`, source `epoch_2_default`. Only the effective values count: a file that writes the same values differently (the explicit form the daemon writes after a runtime mutation, or your own copy that leaves one or both out) keeps the running tuple without an `ERROR`; `--diff` shows the difference as information only and a config plan of it is `noop`. |
| `asn` | restart-required | Identity. |
| `router_id` | restart-required | Identity. Advertised in every OPEN. |
| `listen_port` | restart-required | The listen socket is created at startup. |
| `listen_addresses` | restart-required | Exact passive-bind and active-open source endpoints are selected at startup. SIGHUP preserves the desired edit but pins the running endpoint set; a peer in a newly requested family is rejected before runtime mutation. |
| `cluster_id` | restart-required | RFC 4456 cluster identity; affects every iBGP advertisement. With no explicit value, the effective id is derived from `router_id` while any static or dynamic iBGP client is configured; adding the first such client through SIGHUP keeps the running RR mode and reports `cluster_id (derived)` on every reload, and a runtime edit that would derive it returns `FAILED_PRECONDITION`. |
| `honor_graceful_shutdown` | live | Hot-applied by `reload.rs`. Re-evaluates the GShut LOCAL_PREF de-preference against existing Adj-RIB-In on toggle. Best-effort fan-out; see [Honor-knob partial apply](#honor-knob-partial-apply). |
| `honor_blackhole` | live (with FIB-discard caveat) | Hot-applied when neither the running nor candidate config sets `[global] install_blackhole_discard = true`. When either sets it, `honor_blackhole` is **restart-required** — toggling it would change the discard-spawn-gate decision made at startup. Logged as `ERROR` during reload in that case. Best-effort fan-out; see [Honor-knob partial apply](#honor-knob-partial-apply). |
| `ebgp_requires_policy` | restart-required | ADR-0112/0119 RFC 8212 enforcement mode and raw-presence verdict. Pinned with `config_epoch` as one startup tuple: a changed effective value is reported in `--diff`, rejected by the v1 transaction and logged as an `ERROR` on SIGHUP, which pins the tuple and keeps the running import/export treatment and source verdict at startup. Only the effective values count: a file that writes the same values differently (the explicit form the daemon writes after a runtime mutation, or your own copy that leaves one or both out) keeps the running tuple without an `ERROR`; `--diff` shows the difference as information only and a config plan of it is `noop`. |
| `install_blackhole_discard` | restart-required | The RFC 7999 kernel-discard reconciler spawns once at startup. |
| `allow_blackhole_broad_prefixes` | restart-required | Same — feeds the discard-spawn gate. |
| `blackhole_discard_max_active` | restart-required | The reconciler captures the active-discard cap at startup; SIGHUP pins the running value. |
| `blackhole_discard_install_rate_per_minute` | restart-required | The reconciler captures the install-attempt rate at startup; SIGHUP pins the running value. |
| `blackhole_discard_install_burst` | restart-required | The reconciler captures the install-attempt burst at startup; SIGHUP pins the running value. |
| `multipath_relax` | restart-required | RIB best-path tie-break behavior; reconciling mid-flight would require an Adj-RIB-Out rebuild. |
| `link_bandwidth_weighted` | restart-required | Weighted-multipath behavior (ADR-0068). |
| `next_hop_tracking` | restart-required | Linux route-reflector next-hop watch ranges (`[global.next_hop_tracking]` lists `ipv4` and `ipv6`). The RIB and kernel reader take the lists once at startup; SIGHUP pins the running lists and reports the edit. Validation runs on the pinned candidate, so a mixed edit that leaves tracking enabled while adding a route-server client or `[[fib_tables]]` is refused before any effect. Discard installation also waits for restart. |
| `fast_external_failover` | restart-required | Daemon-wide default for the neighbor and peer-group knob. SIGHUP pins the running value; set the neighbor or peer-group key to change one session without a restart. |
| `max_as_path_length` | restart-required | Threaded into each session's transport config when the peer is built; running sessions keep the ceiling they started with. |
| `dynamic_neighbor_limit` | reload-applied | Admission cap compared live against the dynamic-peer counter (inbound admission and LRU eviction bound); nothing is pre-allocated. SIGHUP updates the admission ceiling immediately; existing dynamic sessions are preserved even if the new limit is below current occupancy, and headroom metrics update on the snapshot swap. |
| `worker_threads` | restart-required | Tokio runtime worker-thread count; the runtime is built once at startup. Zero and omission both select `min(CPU parallelism, 8)`. Switching between them needs no restart. `RUSTBGPD_WORKER_THREADS` overrides. |
| `gr_eor_replay_owners` | restart-required | The RIB takes the listed replay controllers once at startup, alongside the planned-restart End-of-RIB grace windows; SIGHUP pins the running list. |
| `warm_cache_checkpoint_on_shutdown` | restart-required | The shutdown checkpoint writer and its pinned runtime-state directory are selected at startup. |
| `runtime_state_dir` | restart-required | File-system paths (`gr-restart.toml`, `fib-owned.json`, `grpc.sock`) are bound at startup. |
| `[global.unnumbered]` (`router_advertisements`, `ra_interval_secs`) | restart-required | The discovery actor takes its Router Advertisement template and timing when it starts. SIGHUP pins the running values and logs an `ERROR`; interface-only neighbors themselves still reload. |

### Honor-knob partial apply

A `honor_graceful_shutdown` or `honor_blackhole` change recomputes the
effective import and export chains of every EBGP peer. The fan-out is
best-effort: the peer manager installs the new knob value even when it
leaves some peers behind, and the running config advances with it. A peer
is left behind when:

- its chains could not be resolved;
- its session did not take the new chains (it was busy for 500 ms, or its
  session task had departed), so the daemon keeps recording its prior chains;
- the peer manager could not confirm withdrawal of retained routes, so
  some routes the new chains reject may remain; or
- it took the new chains but still owes follow-up work: the RIB rejected its
  new export chain, or the Route Refresh that re-evaluates its `Adj-RIB-In`
  was rejected, was not answered, or is still owed because the session ended
  first. A missed session state query alone does not leave a peer behind. A
  peer positively known to be down owes no refresh and is not
  reported; it re-establishes under the new chains.

The reload receipt reports that step as `known_partial`. The step's `[global]`
target counts as applied. Each left-behind peer is a failure and an
unapplied identity named by its peer key, under the bucket
`honor_graceful_shutdown.apply` or `honor_blackhole.apply`. Unlike other
sequential-route failures, the reload continues with its remaining steps.
Final snapshot adoption does not retry the honor step or clear its failure.
For a dynamic neighbor, the retry targets only the original supplier and
earlier sessions, not routes refreshed by a reconnect. If the peer manager's
own reply is lost, the reload stops for recovery instead of reporting
`known_partial`. The receipt describes only the latest SIGHUP.

An established neighbor without Route Refresh refuses a changed import
policy and stays connected, unless it keeps all its routes under
[`retain_pre_policy`](configuration.md#keep-pre-policy-routes-retain_pre_policy). If a dynamic neighbor then disconnects, the
next unchanged SIGHUP withdraws routes it retained under the old policy.
The reload stays `known_partial` until the RIB confirms the withdrawal.
If both settings were refused, reverting only one still leaves the other
change due. Restoring both settings to the values the neighbor ran before
the retry keeps its routes and the original restart deadline.

Nothing retries a left-behind peer on a timer. The next SIGHUP does, even with
the file unchanged, so the operator action is to fix the cause and send
SIGHUP again (or run `rbgp reload`). After a `known_partial` honor step, each
later sequential-route reload, including a follow-up for coalesced SIGHUP
notifications, runs that step again with the unchanged knob
value. The re-drive retargets only the EBGP peers whose installed chains
differ from the running config or are unknown, or that still owe a Route
Refresh, an export apply, or the removal of retained routes; every other peer
gets no session command. The step is then receipted applied once those peers
acknowledge, or `known_partial` again, naming each peer still behind. A peer
deleted in the meantime is no longer retried. Only a run of the step settles
the retry: a reload rejected before any effect, one that stops before its
honor step, and one that takes the generation route all leave it owed for the
next sequential SIGHUP. The retry is held in daemon memory, and a restart
reapplies every peer anyway.

These also retarget a left-behind peer:

- The next reload that takes the **generation** route. That needs a
  generation-class change (static or interface-only `[[neighbors]]`,
  `[peer_groups]`, inline policies, neighbor sets, global chains,
  `route_flap_dampening`, conditional advertisements, `.rpol` load settings or
  content, datasets, BFD profile definitions or member attachments or outbound prefix maxima) without
  a TCP-AO rotation or listener MD5/GTSM edit, which move the reload to the
  sequential route ([SIGHUP reload routes](#sighup-reload-routes)). The
  generation resolves each live peer against the candidate and reapplies
  each one whose installed chains differ or are unknown, or that still owes
  a refresh. A dynamic peer whose chains still cannot be resolved keeps
  its prior chains. If the session does not answer the daemon's request,
  the daemon rejects the edit and restores the prior generation. If the
  peer lacks Route Refresh and rustbgpd cannot replay the routes locally,
  a refresh owed by this connection stays pending. Reloads that change
  neither its import policy nor the data it uses log a warning naming the
  peer and continue. Reset its session to apply the installed policy to
  all its routes.
  For a dataset change that goes [in place](#policy), the daemon first
  retries an owed import refresh under the installed policy on each affected
  peer. An Established peer whose import policy uses the dataset must
  support Route Refresh unless `retain_pre_policy` has kept enough input
  to replay every affected family. For a down peer, the daemon must confirm
  that the session has ended and the RIB holds no routes for it. Retry
  after any GR or LLGR retention expires. If the daemon cannot confirm
  either outcome, or an affected export policy is still pending, it rejects
  the reload before publishing the new data. A rejected reload can still
  have requested refreshes under the installed policy. If an affected
  peer still owes a refresh, the daemon rejects a dataset change that
  also removes or replaces that peer. Make those changes in separate reloads.
- A later per-peer policy apply that reaches the peer: a sequential policy,
  peer-group or neighbor edit or a runtime policy mutation that touches it,
  or a full validation-state refresh, which delivers an owed Route Refresh.
- A later change to the knob, including reverting it.
- A daemon restart.

A policy update that a busy session does not take within 500 ms is withdrawn:
the session keeps its prior chain. A session task that ends without answering
may have installed the new one. The daemon keeps recording the prior chain for
that peer but treats the installed chain as unknown, so the next apply
that reaches the peer, such as a revert of the knob, resends its chain and
refreshes even when the chain matches the record. A later acknowledged
update clears that state.

`apply_bum_enforcement` is **restart-required** but is a top-level
(document-root) key, **not** a `[global]` key — EVPN BUM-port enforcement is
pinned per ADR-0057.

### `[global.telemetry]`

| Field | Class | Notes |
|---|---|---|
| `prometheus_addr` | restart-required | The exporter listener binds at startup. |
| `dataplane_readiness` | restart-required | The alpha `/dp-readyz` probe and its worker inventory are selected at startup. |
| `log_format` | restart-required | The log subscriber is installed once at startup; a reload keeps the running `"json"` or `"text"` format. Other values fail config parsing before reload mutation. |

### `[global.telemetry.grpc_tcp]` and `[global.telemetry.grpc_uds]`

Both transports bind at startup. Reload keeps the running listener settings.
Validation checks the listener's principal, token file and socket path only
when that listener is enabled. Check the enabled configuration before you
restart; a disabled listener can hide an invalid setting.
API candidates below `operator_only` can name only credential files in
the running configuration, even for a disabled listener.

A reload refuses a config whose enabled listeners name a missing or invalid
credential file. Until you restart, the listeners keep using the files that
they started with, also if the config no longer names them. If one of those is
missing, unreadable or invalid, the other edits apply, but no listener gets new
credentials and the reload settles as `known_partial` at
`grpc_credentials.reload`. The log names the file.

| Field | Class | Notes |
|---|---|---|
| `address` | restart-required | Listener address. |
| `enabled`, `max_tier`, `principal` | restart-required | The whole listener config is pinned to the live listener on reload. |
| `tls_expiry_warning_seconds` (`grpc_tcp`) | restart-required | Pinned with the rest of the listener config. |
| `tls_client_crl_file` path (`grpc_tcp`) | restart-required | Adding, removing, or moving the CRL is pinned with the listener; the CRL bytes behind an unchanged path reload with the other credentials. |
| credential bytes behind unchanged token/TLS paths | reload-applied | Staged for all listeners and published as one atomic generation after the runtime reload is acknowledged; existing connections/streams survive. |
| token/TLS paths or auth mode | restart-required | Listener shape and configured paths remain pinned. |
| `path` (`grpc_uds`) | restart-required | UDS path bound at startup. |
| `mode` (`grpc_uds`) | restart-required | Permissions set at bind time. |

## `[policy]`

The `[policy]` section supports genuinely structural hot-reload — named
definitions, neighbor-sets, and chains all add/change/remove cleanly via
reload.

| Field | Class | Notes |
|---|---|---|
| `definitions` (named) | live | Add/remove/edit named policy definitions; re-evaluated on the next distribution pass. |
| `neighbor_sets` (named) | live | Add/remove/edit named neighbor sets; the resolved set drives per-peer chain bindings. |
| `import_chain` (named) | live | Reorder, add, or remove named imports. Removing the last entry while eBGP peers inherit it is a fleet-wide ADR-0112 policy-presence transition: it is qualified for Route Refresh across every affected peer first, and rejected whole if any peer cannot converge it. |
| `export_chain` (named) | live | Reorder, add, or remove named exports. |
| `[policy.route_flap_dampening]` | live (generation route only, disabled-only schema) | Validate the parameters and adopt the disabled block with the generation snapshot. Effective eligible enablement is refused in both modes. Incompatible sequential edits are rejected; there is no RIB install or route effect yet. |
| `[policy.conditional_advertisements]` | live (generation route only) | Add, remove, or edit named conditional-advertisement definitions (ADR-0137). Each definition must reference defined policies and list at least one unicast condition prefix. A bare prefix matches exactly. To let more-specific routes satisfy the condition, specify a range with `ge`, `le` or both. Edits commit with the reload generation; the sequential route rejects a candidate that changes a definition. Unchanged content (mode, prefixes, `settle_time`, and both compiled policies) keeps its state and resyncs nothing; new or changed content, including an edit to a referenced policy, is evaluated immediately and resyncs the attached neighbors. A failed generation restores the prior applied state and settle deadlines of the definitions it changed, and of those whose `condition_policy` reads a dataset it published. It then observes them again against the restored configuration. An observation that differs from the one before the reload starts `settle_time` again at the restore; otherwise the earlier deadline stands, even if a route changed and changed back meanwhile. Other definitions keep the state they reached meanwhile. For them, a route that the failed reload's import policy removed and the rollback brought back is a route change like any other, so it can restart `settle_time`. |
| `rpol_files` | live | SIGHUP recompiles the referenced `.rpol` files and hot-applies materially changed chains to exactly the affected peers (Route Refresh for changed import chains). Config transactions reject a candidate whose compiled `.rpol` registry changed as unsupported — the files live outside the candidate TOML (`src/config/mod.rs`, transaction classification) — so apply `.rpol` changes via SIGHUP. |
| `rpol_roots` | live | Extra `import` resolution roots; any change selects the generation route and reloads through the same SIGHUP recompile path. |
| `rpol_max_graph_bytes` | live | Read from the incoming config on every load (`load_rpol_files` consumes it before compiling each unit), so the value in the reloaded file governs that same SIGHUP's recompile — no restart, no second reload. A candidate/reloaded config whose units exceed its own budget is rejected whole; the running generation is untouched. |
| `require_passing_tests` | live | Read from the incoming config on every load, like `rpol_max_graph_bytes`: with it on, a SIGHUP whose `.rpol` units have a failing in-language test is rejected before any runtime effect (the error names the file, the test, and the expected and actual outcome), and the running generation is untouched. Turning it on while the loaded units fail their tests rejects that same reload. Config transactions reject a change to it as unsupported, like the other `.rpol` load settings. |
| `[policy.datasets]` | live | SIGHUP stages content for generation settlement. Changed contents normally go in place, through the live handles the running policies already read, and referencing peers are refreshed; this includes reloads that add, remove or replace neighbors. rustbgpd instead installs the referencing import and export chains again, bound to the new contents, when a neighbor that reads the changed dataset keeps its session and also changes its own policy chain, conditional advertisements, `local_ipv6_nexthop` or `remove_private_as`, or its inbound prefix limits or their action while its import policy reads the dataset, or when a neighbor that is being removed, replaced or rebound has a conditional advertisement that reads it. A conditional advertisement reads a dataset through its `advertise_policy` or its `condition_policy`; in these reloads every dataset that changed gets new contents this way, not only the ones that neighbor reads, so any condition that reads one of them, including an unrelated neighbor's, is evaluated at once, like an edited definition, and a `settle_time` already running for it ends. To keep the delay, change the datasets and the policy in two separate reloads. No import or export chain then runs with the other configuration's contents, a reinstalled chain with unchanged rules keeps its counters, and a rollback puts the prior chains back without republishing contents. This costs a rebuild of each affected update group's table. For an in-place change, export re-evaluation reaches every member of the referencing peers' update groups and takes one of three paths. A per-peer full resync is used when any of them has no live outbound registration or sends a family other than IPv4/IPv6 unicast and VPNv4/VPNv6, when a VPN best-path selection is held by graceful-restart deferral, or while any conditional advertisement is installed. Otherwise only the routes whose prefix (a VPN route's inner prefix) or origin AS the old and new contents answer differently are re-evaluated, provided every export chain probes the swapped dataset only with `route.prefix in` or `route.origin-as in`, no chain reads a different dataset handle of the same name, and no other publication of that dataset intervened. If any of those three conditions fails, the full re-evaluation runs once per update group and sends members only the routes whose export changed (see [refresh and observability](rpol-language.md#refresh-failure-and-observability)). Content-equal re-reads are no-ops; malformed input rejects before publication. Adding, removing, or re-mapping an entry (a member's datasets, say) rides in the same generation: a new dataset must load cleanly or the candidate is rejected at load, a removed one must no longer be declared, and a re-mapped one is a content change through its existing handle. Compensation of an in-place change restores prior contents at a new generation, after the neighbors it added, removed or replaced are back as they were, and the prior binding set with the prior config. If one of those neighbors cannot be put back, the rollback stops before contents and policies, and the daemon exits with status 70; see [dataset settlement](operations.md#configuration-reload-sighup). |
| `[policy.explain] enabled` (ADR-0073) | live (next session) | A reload or `rbgp config apply` leaves established sessions unchanged; the config diff and plan say so. Each peer takes the new setting when BGP next reaches Established, after a reconnect or `rbgp neighbor <addr> reset`. No daemon restart is needed. This affects diagnostics only, not route acceptance. |
| `[policy.explain] cache_size` (ADR-0073) | live (next session) | The new cache capacity applies at the next establishment, not in place. |
| `[policy.reject_retention] enabled` | live (next session) | Like import explain, rejected-route retention changes at the next establishment after a reconnect or neighbor reset. It does not affect route acceptance. |
| `[policy.reject_retention] capacity` | live (next session) | The new store capacity applies at the next establishment, not in place. |

## `[rpki]`, `[bmp]`, `[mrt]`

| Section | Class | Notes |
|---|---|---|
| `[rpki]` | restart-required | The daemon reads `rank_by_validation` and `cache_servers` at startup. Editing a cache `address` needs a restart. A DNS change for the same name takes effect on reconnect. |
| `[bmp]` | reload-applied | SIGHUP and config transactions, including the first and last collector. A `monitor` change such as adding `rib_in_post` reconnects only the changed collector. `sys_name` and `sys_descr` affect all collectors. [Connection and table rules](configuration.md#bmp). |
| `[mrt]` | restart-required | The MRT manager takes its writer settings, including `max_files`, at startup; the output directory is prepared and checked before each dump. |

For `[rpki]` and `[mrt]`, the SIGHUP error and config diff name the edited field, for example
`cache_servers[0].refresh_interval` under `[rpki]`. Indices are zero-based
positions in the configured lists. The JSON diff exposes `rpki_changes`,
`bmp_changes` and `mrt_changes`. Only the restart-required sections and
their qualified field names appear in `restart_required_sections`.

The diff and log show old and new values for numeric endpoints, timers,
limits, flags and protocol settings. They show only the field name for RTR
MD5 passwords and TCP-AO keys, BMP system names and descriptions, and MRT
output directories and filename prefixes. The text diff marks those values
as `<changed>`. The JSON diff uses `null` for their old and new values,
including when a whole section or cache server is added or removed.

[ADR-0134](../adr/0134-reload-monitoring-and-validation-endpoints.md) records
the BMP decision and the proposals for RPKI and MRT.

## `[gnmi_dialout]`

| Section | Class | Notes |
|---|---|---|
| `[gnmi_dialout]` (whole section) | reload-applied | SIGHUP reconciles the dial-out target set in place: removed targets stop (their `gnmi_dialout_connected{target}` series is reaped), added targets start, changed targets tear down and redial, unchanged targets keep their live collector connection. The new section is validated during reload preflight; a rejected config leaves the running targets untouched. TLS key/cert *file contents* rotate without any reload — the files are re-read on every (re)connection attempt. |

<a id="evpn_instances-evpn_ip_vrfs-ethernet_segments"></a>
## EVPN coordinator sections

`[[evpn_instances]]`, `[[evpn_ip_vrfs]]`, and `[[ethernet_segments]]` reuse
the ADR-0063 EVPN runtime coordinator on SIGHUP for the same supported live
shapes as `EvpnService.ApplyEvpnRuntime`: single L2VNI/IP-VRF/ES
add/delete/redefine within the documented identity bounds, atomic tenant
teardown, `ip_vrf` relink, additive build-up, and standalone L2VNI swaps that
only combine L2VNI adds with standalone L2VNI deletes without reusing a
retiring IMET key (`(rd, ethernet_tag, local_vtep_ip)`), plus L2VNI-only batch
redefines that neither relink IP-VRF membership nor reuse another L2VNI's IMET
key. Mixed edits beyond those shapes — including an L2VNI swap that reuses a
retiring IMET key, which separates into delete then add — now hot-apply
through the **[#268 plan decomposer](https://github.com/lance0/rustbgpd/issues/268)**: the candidate is
split into an ordered sequence of already-supported primitive plans (deletes
→ redefines → `ip_vrf` relink → adds), each committing **its own runtime
generation** — one SIGHUP produces N generations in `rbgp`/gRPC runtime
snapshots and logs, one per step. Every step is validated up front, before
anything commits; a candidate with an unsupported step (an IP-VRF
L3VNI/device/table identity redefine, an L2VNI redefine reusing another
L2VNI's IMET key, or a shape that violates an invariant under the fixed phase
order — relink away from an IP-VRF deleted in the same candidate, relink onto
an IP-VRF added in the same candidate, an ES left memberless or assigning a
VNI still owned by another ES mid-sequence, a `gateway_ip` IP-VRF left
without a linked L2VNI mid-sequence, or an IP-VRF redefine reusing a route
distinguisher still in use) fails closed naming the offending step. A residual
mid-sequence convergence failure stops the sequence: generations committed by
earlier steps stay committed (no cross-step rollback). A fully compensated
failing step preserves the prior model; unrestored or unacknowledged effects pin
the coordinator. SIGHUP fences either partial sequence for recovery. The runtime
snapshot advances only after the coordinator and daemon actor converger
accept the candidate. If an edit needs an EVPN actor outside the startup
configuration, SIGHUP keeps the running EVPN tables before choosing the
reload route, reports a pending restart and can apply unrelated edits.
An actor convergence failure leaves the last committed runtime model in
place and logs the error. Static
`rustbgpd --diff` is shape-aware: it lists coordinator-supported EVPN edits
under reload-applied — a decomposable mixed edit shows as "hot-applied
through the ADR-0063 coordinator (decomposed: N steps, one runtime
generation each)" — and keeps undecomposable mixed edits or restart-only
identity changes in restart-required. The daemon starts its L2VNI, SVI-MAC and
IP-VRF actors only for the startup config, so the first L2VNI, the first
`advertise_svi_mac` and the first IP-VRF are restart-required too. Without an
L2VNI, so is removing
several IP-VRFs at once; one per reload is live. `rbgp config diff` uses the actors
that the running daemon started; `rustbgpd --diff` takes the old file for its
startup config. Neither can predict an actor that failed to start or a later
convergence failure; those remain runtime SIGHUP outcomes.

A runtime-only `ApplyEvpnRuntime` change does not update the config snapshot
that `rbgp config diff` and `config plan` compare. Check `rbgp evpn vrfs` if
you mix the two interfaces. For example, without an L2VNI, removing two
IP-VRFs from the file shows a restart in the preview. If the RPC already
removed one, SIGHUP has only one left to remove and can do it live.

**Managed SVD exception:** adding, removing or remapping a VLAN-to-VNI
binding on a bridge with a startup-managed SVD requires a restart. SIGHUP
pins the EVPN model before choosing the reload route, so independent edits
can still apply. `rustbgpd --diff`, the reload log and `rbgp config
last-reload` name the SVD and the affected mappings. `ApplyEvpnRuntime`
refuses these edits, including validation-only requests. Changing route
targets without changing the binding does not trigger this restriction.

| Section | Class | Notes |
|---|---|---|
| `[[evpn_instances]]` | coordinator-gated | Supported ADR-0063 L2VNI shapes hot-apply, including standalone L2VNI swaps and L2VNI-only batch redefines; mixed edits decompose into ordered primitive steps ([#268](https://github.com/lance0/rustbgpd/issues/268)), one committed generation per step. The first L2VNI on a daemon started without one, and the first `advertise_svi_mac = true` on a daemon started with it off on every instance, need a restart. |
| `[[evpn_instances]].duplicate_ip_detection` | coordinator-gated | Uses the full L2VNI redefine path even for a diagnostic-only edit: withdraws/replays local routes and clears duplicate-MAC quarantine. Clears IP move windows and removed-owner history while seeding preserved local/remote bindings without recounting them. Disabled by default. |
| `[[evpn_ip_vrfs]]` | coordinator-gated | Supported IP-VRF add/delete/redefine and `ip_vrf` relink hot-apply (except the [first IP-VRF on a daemon started without one](configuration.md#evpn_ip_vrfs)), including decomposed mixed edits ([#268](https://github.com/lance0/rustbgpd/issues/268)); L3VNI/device/table identity changes stay restart-required by design — kernel VRF identity lifecycle (destroy + recreate); a runtime drain/recreate risks a dual-state window (see the ADR-0063 amendment). |
| `[[ethernet_segments]]` | coordinator-gated | Supported ES add/delete/redefine and atomic tenant teardown hot-apply when the segment actor can converge; the first segment on a daemon started without one starts the actor live; mixed edits decompose ([#268](https://github.com/lance0/rustbgpd/issues/268)) with ES redefines applied one segment per generation. |
| `[evpn_core_isolation]` | coordinator-gated | ADR-0140 core-isolation hold. Commits with the EVPN runtime config (the row plan is a no-op for the EVPN model, like an `interface`-only edit, and the apply reports `COMMITTED` with `bindings_changed`), then republishes to the hold controller: `enabled`, `uplinks` and both timers apply live, and a changed timer keeps the hold's running clocks. Disabling the table or removing a binding releases the affected links at once; enabling it after startup arms no startup hold. `rustbgpd --diff` lists it with the EVPN runtime coordinator. See [`[evpn_core_isolation]`](configuration.md#evpn_core_isolation). |
| `[managed_netdevs]` | restart-required | ADR-0091 bridge, fixed-VNI VXLAN, SVD / collect-metadata VXLAN, VLAN upper, VRF, and L3VXLAN lifecycle is resolved at startup and reconciled by the dataplane actor (create, stamp, restart adoption, same-owner orphan reap). Managed netdevs are not live-mutable in this tranche. |

## SRv6 VPN edge

On Linux, `[srv6]`, `[[srv6_locators]]` and `[[vrfs]]` form one transaction
family. SIGHUP can also combine live and restart-only edits. The running
configuration keeps the old values for the latter; reloading the same file
still reports the pending restart. A restart reads the whole file.
The complete file must validate both before and
after the daemon pins the running values.

| Change | When it takes effect |
|---|---|
| `[[vrfs]]` add or remove a `table_id` (including the first or last VRF), change `name`, `rd`, `import_route_targets` or `export_route_targets` | Live, without resetting BGP sessions. The Linux device must already exist for forwarding. |
| `[srv6]` `encapsulation` | Live. |
| `[[srv6_locators]]` add, remove or change `name`, `prefix`, `block_len` or `usid`; `[[vrfs]]` `locator`, or `sid_behavior` on other addresses | Live. Install new SIDs before advertising. Delay removal of old SIDs for 10 seconds after local RIB acceptance. This does not protect against external deletion. Another generation of the same VRF waits, an undo does not. Slow peers or selection holds can outlast this interval. |
| `[[vrfs]]` `device`, or `sid_behavior` at the same address | Live, with a traffic interruption on the affected table. Plan and apply name it. |
| `[srv6]` `source_address` | Live, with a traffic interruption on all retained tables. Plan and apply name them. |
| `[srv6]` `underlay_device` | Restart while retaining a table. Otherwise live. |
| Transfer a running table between SRv6 and either FIB or EVPN in one reload | Refused. Release it first and verify cleanup before reuse. |

A VRF without SRv6 settings, for [BGP neighbors](configuration.md#bgp-neighbors-in-a-vrf),
differs: a reload adds or removes it together with its neighbors and its
`[[fib_tables]]` entry. A change to a running one, or to its `[[fib_tables]]`
entry, waits for a restart. Its neighbors change live, like those of the
global table.

See [Change a running VRF](../how-to/srv6-vpn-edge.md#change-a-running-vrf)
for withdrawal order and how to check convergence.

## `[[networks]]`

| Section | Class | Notes |
|---|---|---|
| `[[networks]]` | live | The daemon announces added prefixes, sends changed attributes and withdraws removed prefixes, once the rest of the reload is in place. Sessions and [injected routes](api.md#unicast-injection-contract) stay as they are. Entry order and how prefixes are grouped make no difference. Removed prefixes are withdrawn before new ones are announced, so a neighbor with a prefix limit does not count both lists. Only a removed prefix that overlaps a new one waits until the new one is out, so that no address loses its route: a limit must leave room for these. The daemon works through a long list 32 prefixes at a time and answers reads and readiness checks in between. Routes that neighbors send meanwhile [wait for the whole list](configuration.md#networks). A reload that is rejected, or stops part way, keeps the running list; the next one retries. |

A transaction can change the section alone,
[with neighbors, peer groups and policy](#neighbors-groups-and-policy-in-one-transaction)
in any mix, or with one other supported family except `[[fib_tables]]` and
`[[bfd_profiles]]`. So a new neighbor and the prefix for it can be one change.
Abort, expiry and `rbgp config rollback` announce the earlier list again. Routes
already sent cannot be recalled from other networks.

`rbgp config diff` and `rbgp config plan` name each prefix:

```text
  + [[networks]] 2001:db8:1::/48
  ~ [[networks]] 192.0.2.0/24
  - [[networks]] 198.51.100.0/24
```

With `--json`, the same lists are in `reload_applied.networks`
(`added`, `changed` and `removed`).

## `[[fib_tables]]` and FIB runtime

| Section | Class | Notes |
|---|---|---|
| `[[fib_tables]]` | reload-applied | Hot-applies to the running ADR-0061 FIB reconciler on SIGHUP (add/remove a table; change `protocol` / `resolve_via_table` / `allowed_neighbors` / `allowed_peer_groups` / `policy` / `max_routes` / ECMP caps / `families`). Snapshot advances only after the actor acks. If the kernel refuses to withdraw a route from a removed table or a removed address family, the daemon puts the previous tables back, fences itself (`known_divergence`) and exits 70, which ends every BGP session. Fix rows that `rbgp rib fib` shows as `failed` before you remove a table or a family. If the FIB step is rejected while the snapshot still advances, later `SetFibTable` / `DeleteFibTable` refuse with `FAILED_PRECONDITION` naming the differing tables until another SIGHUP applies them or the daemon restarts. Starting FIB from an empty config (reconciler not spawned) still requires a restart. |
| `[global] install_blackhole_discard` (FIB-side) | restart-required | See `[global]` above. |

## `[[bfd_profiles]]`

| Section | Class | Notes |
|---|---|---|
| `[[bfd_profiles]]` | reload-applied when unused | Add profiles, including the first, or edit or remove unused ones. Order does not matter. Only SIGHUP can attach a new profile to a neighbor, peer group or existing range in the same change. Transactions accept profile definitions alone and refuse changes to profiles in use. |

A disabled or interface-only neighbor, group or range still counts as a user.
A session left over from a removed range keeps its timers but no longer
counts. SIGHUP keeps the running definition of an in-use profile and applies
other valid edits if the combined config passes validation.

To avoid restarting, move the users to another profile. If that reload also
edits or removes the old definition, `rbgp config diff` can predict a second
reload. Look for `[[bfd_profiles]] (reload again, no restart)` in the log or
`rbgp config last-reload` only after the last user moves. If the daemon refuses or rolls back
the reload, the old profile stays in use. See [changes to apply separately](configuration.md#bfd-rfc-5880--5881--5882--5883).

## `[security.grpc.*]`

| Field | Class | Notes |
|---|---|---|
| `[security.grpc] enforcement` | restart-required | `tier` is the sole typed value, consumed by the gRPC interceptor at server bind time. Retired `legacy` is rejected with the ordinary unknown-value error. |
| `[security.grpc.roles]` | restart-required | Principal → role (`observer` / `automation` / `operator`) map read at bind. The per-method tier matrix is compiled into `crates/api/src/authz.rs` and is not runtime-configurable. |

## `[flowspec]` (ADR-0135)

The RIB's receive-side feasibility mode is fixed at startup. SIGHUP retains
that running value while keeping the operator's edited desired configuration;
subsequent diffs still report the restart requirement. Config transactions
reject changes to this section.

| Field | Class | Notes |
|---|---|---|
| `validation` | restart-required | `"off"` (default, including an omitted table) preserves existing behavior. `"rfc9117"` enables received IPv4/IPv6 FlowSpec cross-RIB feasibility checks. Both enabling and disabling require a restart. |

## `[inbound_admission]` (ADR-0120)

The per-source accept-rate limiter is built once by the accept-path
owner at startup; hot-applying an aggregation-length or capacity change
would invalidate every live bucket and re-open a fresh burst allowance.
Every change requires a restart and logs an `ERROR` during reload.
Validation checks both aggregation lengths even when the limiter is off.
Only an enabled limiter requires a positive rate and burst and a table
capacity in the range below.

| Field | Class | Notes |
|---|---|---|
| `enabled` | restart-required | Off (default) ⇒ accept behavior unchanged; the limiter is never built. |
| `rate_per_minute` | restart-required | Token-bucket refill rate per source aggregate. |
| `burst` | restart-required | Token-bucket depth per source aggregate. |
| `v4_aggregation_len` | restart-required | IPv4 bucket-key prefix length (8–32). |
| `v6_aggregation_len` | restart-required | IPv6 bucket-key prefix length (16–128); default /64 because per-/128 accounting is trivially evadable. |
| `table_capacity` | restart-required | Fixed LRU tracking-table capacity (64–65536). |

## Rejected configurations (parse-time)

These are the `ConfigError` variants in `src/config/validation.rs` that
refuse a config outright. The daemon either fails to start (initial
load) or rejects the reload and keeps running on the previous config
(SIGHUP).

| Validation rule | Trigger | Notes |
|---|---|---|
| `route_flap_dampening` effective enablement | Eligible static or dynamic eBGP neighbor resolves true | Runtime integration is not implemented; explicit true on iBGP or route-server clients is also refused. Inherited settings do not apply to these excluded roles. |
| Dampening parameter constraints | `[policy.route_flap_dampening]` timers or thresholds are invalid | Validated even while disabled; `suppress` must not exceed the computed ceiling. |
| `strict_role` requires `role` | `[[neighbors]] strict_role = true` without `role` | RFC 9234 requires Roles to be configured before strict mode is meaningful. |
| `disable_ipv4_unicast` requires a non-IPv4-unicast family | `[[neighbors]] disable_ipv4_unicast = true` with effective `families` resolving to `ipv4_unicast` only | The combination is contradictory: the session could never negotiate any family. |
| `link_local_next_hop` requires an interface-bound link-local neighbor | Effective `link_local_next_hop = true` on a numbered neighbor, or on a peer group used by `[[dynamic_neighbors]]` | Capability 77 needs the interface scope that only an interface-bound IPv6 link-local session has. |
| `[global.next_hop_tracking]` CIDR lists | Malformed CIDR, `/0`, length above the family maximum, an IPv6 range under `ipv4`, or an IPv4 or IPv4-mapped range under `ipv6` | `invalid global.next_hop_tracking`. |
| `[global.next_hop_tracking]` platform and role | Enabled on a non-Linux target, or with any `route_server_client = true` (neighbor, peer group, or dynamic range), `[[fib_tables]]`, or `install_blackhole_discard = true` | `invalid global.next_hop_tracking`; mixed SIGHUP validation checks the pinned running value too. |
| `role` requires eBGP | `[[neighbors]] role = "..."` on an iBGP session (`remote_asn == global.asn`) | RFC 9234 §4 scopes Roles to eBGP. |
| `tcp_ao` mandatory fields | Missing `key`, `send_id`, `recv_id`, or `algorithm` | TCP-AO MKT is incomplete. |
| IPv4-mapped IPv6 neighbor or dynamic prefix | `[[neighbors]] address` is IPv4-mapped IPv6, or `[[dynamic_neighbors]] prefix` effective network is IPv4-mapped IPv6 (length >= 96) | The IPv6 listener is `V6ONLY` and range matching is family-exact; write the IPv4 form instead. |
| Host-length dynamic range equal to a static neighbor | `/32` or `/128` `[[dynamic_neighbors]] prefix` equals a static `[[neighbors]] address` | The range can never accept that address, and with MD5 its kernel key would shadow the neighbor's; remove the range or widen its prefix. |
| Authenticated dynamic range intersecting `fe80::/10` with interface-only neighbors | `[[dynamic_neighbors]]` with `tcp_ao` or peer-group `md5_password` intersects `fe80::/10` while any interface-only neighbor is configured | Interface-only sessions arrive unsigned on `fe80::/10`, so their inbound SYNs would be dropped without a log; move the range off link-local. |
| `bfd.profile` references unknown profile | The `[[bfd_profiles]]` entry referenced by `[[neighbors]] bfd.profile` doesn't exist | |
| iBGP-only fields on eBGP (or vice versa) | `route_reflector_client = true` on eBGP, etc. | |
| Cross-section reference integrity | `peer_group` references a missing `[peer_groups.<name>]` entry, `import_policy_chain` names a policy that no `[policy.definitions.<name>]` or loaded `.rpol` file defines, etc. | |
| TOML schema (`#[serde(deny_unknown_fields)]`) | Any misspelled or extraneous field | Catches typos before the daemon sees them. |

## Validation-only constraints

These are checked at parse time but don't drive any runtime behavior of
their own — they exist to keep the schema honest.

| Constraint | What it enforces |
|---|---|
| Cross-section reservation | E.g. static `[[neighbors]]` cannot set `remote_asn = 0`; that sentinel is reserved for `[[dynamic_neighbors]]` accept-any matching. Flagged at parse, no runtime effect of its own. |
| Address-family well-formedness | `families = ["ipv4_unicast"]` accepted; misspellings rejected at parse, used at session-establishment. |

## How to verify a reload before applying

```sh
# Parse + validate, do not apply
rustbgpd --check /etc/rustbgpd/config.toml

# Compare the candidate file against the current on-disk config; print
# expected reload class per change (for a live-daemon comparison use
# `rbgp config diff`)
rustbgpd --diff /tmp/new-config.toml /etc/rustbgpd/config.toml

# Apply via SIGHUP and wait for the outcome (exit status 0 only for complete)
rbgp reload
# …or signal without waiting, then read the receipt
systemctl reload rustbgpd   # or: kill -HUP $(pidof rustbgpd)
rbgp config last-reload

# After the reload: compare the installed file against the running config.
# Restart-required edits stay listed here until the next restart.
rbgp config diff /etc/rustbgpd/config.toml
```

Both diff commands follow `diff`(1). `rustbgpd --diff` exits 0 for no
actionable changes, 1 for actionable changes and 2 for a load error.
`rbgp config diff` exits 0 for no changes, 1 for changes and 2 for an error.

One follow-up reload serves all SIGHUP notifications the daemon receives
during a reload. After the running reload settles, the follow-up checks
for a pending transaction before reading the TOML and its sources again; see
[Configuration reload](operations.md#configuration-reload-sighup).

`rustbgpd --diff` calls into the same `ConfigDiff` machinery and route
classifier the reload path uses. Offline `rustbgpd --diff` evaluates
configuration and bindings, not dataset file contents: when datasets are
declared it reports `datasets: contents not compared (N declared); a reload re-reads them`
rather than claiming `No changes.`

`rbgp config diff` compares compiled entries with the live datasets. Changing
only a dataset takes the generation route. Combining that change with, for
example, `honor_graceful_shutdown` makes SIGHUP reject the whole candidate.
The diff still names the dataset and reports the counts. SIGHUP reads the
files again, so the result can change if a file changes after the diff.

`rbgp config diff` resolves relative `.rpol` and dataset paths from the
candidate file's directory before sending the configuration to the daemon.
Below `operator_only`, a
candidate sent over the API (diff, plan, or EVPN apply) may name only `.rpol`
files, `rpol_roots` and dataset files that resolve under the running config's
policy directories: its `[policy] rpol_roots` and the directories of its
`.rpol` and dataset files. The daemon resolves each configured policy directory
when that path is first accepted at boot or on a SIGHUP that introduces or
changes it in the config text, and keeps that resolved identity across API
commits and across subsequent SIGHUPs whose config still names the same path
(logging a warning if the on-disk target moved). A directory or symlink swapped
in between is therefore not adopted by a no-change or timer-driven SIGHUP; edit
the config to name the new path and reload to adopt a new confinement root. An
`rpol_roots` entry that is a regular file admits only that file, as a path the
candidate names; the directory around it is not a policy directory. Unless
another policy directory covers that directory, this has two consequences below
`operator_only`. Another module cannot `import` that file. And `import` lines
written in it are looked up only under the candidate's policy directories,
never relative to the file's own directory: with
`/etc/x/main.rpol` and `/etc/x/lib` both listed in `rpol_roots`,
`import "lib/common.rpol"` in `main.rpol` is refused, while
`import "common.rpol"` resolves. Listing `/etc/x` in `rpol_roots` admits both.
A candidate outside confinement is skipped when a later admitted root has the
same relative import path. Parents derived from `.rpol` and dataset paths join
the policy directories only when they resolve to a directory; a non-directory
parent never becomes a file root.
The candidate's gRPC TLS and token file paths must be ones the running config
already uses. These checks apply to candidates over the API only; on-disk
imports resolve as before. A confined API import treats a protected first hit
like a path outside the roots, so it continues to a later admitted root copy
and reports escape only when no copy resolves. The file each of those paths
resolved to when the config was accepted is not admitted as a policy source
across API commits, and neither is the file the path resolves to when a
candidate is loaded; a credential symlink rotated in between therefore keeps
both its old and its new target out of that load. Credential file identities
recorded when the config was accepted are carried unchanged across API
commits, so the identity set stays bounded by the credentials; they keep a
protected credential file refused under a new name after a rename, and a
candidate load also records the identity of the credential target it resolves
for that load. The running config file is not kept in that identity set: its
accepted and capped superseded open descriptors protect it, including a
renamed superseded config file, without accumulating refusals across API
commits when inodes are reused. The accepted credential identity remains until
the next accepted reload, which records the identities in effect for that
config; a target observed only by an earlier candidate load, or a rotation no
load observed, is not retained by identity for later loads. If an inode number
is reused for a new credential file after a protected file was deleted, the
new file can be refused by recorded identity until the next accepted reload;
this fails closed. An unreadable protected path is tolerated only when that
path has a recorded credential identity and the opened source has one link;
an unrecorded path, including the running config path, or a multi-link source
still fails closed. An unchanged SIGHUP keeps a root that was unresolved at
acceptance unresolved even if a directory or symlink appears there later, and
an explicit `rpol_roots` file entry still wins over a derived parent.
Operator callers may stage candidate sources
elsewhere, including on `ApplyEvpnRuntime`. For every API caller, compile and
dataset errors for those files report path, line and column without quoting file text; `rbgp policy check`
on the host shows the full diagnostic.

## Related

- [`docs/reference/configuration.md`](configuration.md) — field-by-field config reference.
- [`docs/reference/operations.md`](operations.md) — operator runbook (startup, SIGHUP, upgrade).
- [`docs/adr/0061-opt-in-unicast-linux-fib-integration.md`](../adr/0061-opt-in-unicast-linux-fib-integration.md) — FIB-discard reconciler scope.
- [`docs/adr/0067-bfd-single-hop.md`](../adr/0067-bfd-single-hop.md) — original BFD actor and coupling design; current reload behavior is specified above.
- [`docs/adr/0071-bgp-roles-otc.md`](../adr/0071-bgp-roles-otc.md) — RFC 9234 roles + OTC reload semantics.
- [`docs/adr/0134-reload-monitoring-and-validation-endpoints.md`](../adr/0134-reload-monitoring-and-validation-endpoints.md) — Live BMP collectors and proposed changes for RPKI RTR caches and MRT dumps.
