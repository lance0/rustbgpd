# Which routes a neighbor requested

A neighbor can narrow its request while its first table is still in the
writer. The sender has to withdraw what the neighbor received, even if a
shared table still contains those routes. It also has to send the table before
its completion marker: a Graceful Restart helper deletes any routes still
stale at End-of-RIB.

Run `just check-route-request` from the repository root. This optional local
check needs Bash, Java and GNU coreutils. The [runner](../tlc.sh) checks the
pinned TLA+ tools 1.8.0 jar before use. Set `TLA2TOOLS_JAR` to use a local copy.

## What the receiver sees

The [model](RouteRequest.tla) has two eligible keys and one that export
policy denies. A key stands for a prefix or a route with a distinct Route
Target. A request can match either eligible key, neither, or everything.
A full match also tests that the denied route stays out.

`adj` records what the writer accepted. `wire` changes only when the neighbor
reads the one-slot queue. Until then, further changes accumulate for resync.
The marker names the table at admission, not a later table. A helper keeps
old routes stale across a reconnect. Begin-of-Route-Refresh (BoRR) marks the
current view stale again. Announcements refresh those rows and withdrawals
remove them. End-of-RIB or End-of-Route-Refresh (EoRR) sweeps the rest. The
check observes missing withdrawals before the sweep can hide them.

| Run | Interleavings |
|---|---|
| `orf` | Fresh client or helper, with or without our selection hold. `DEFER` installs a list without opening the gate. A changed prefix uses it. `IMMEDIATE` and plain refresh request the table. Remove-all installs permit-all in either mode. |
| `late` | A withheld unicast family can become sendable before or after selection or replay grace ends. A plain refresh can arrive before the family becomes sendable. |
| `rtc` | Our RT-Constrain selection is deferred independently of VPN export. A peer's completion cancels its 60-second cap and waits for membership publication. Without completion the cap releases the marker for the current view. |
| `group` | Two VPN clients share a changing policy table. Each changes its own membership. The first may stall, including between its initial data and marker. The second already completed its first table and reads each admission immediately. |
| `flap` | Reconnect between plain and filtered sessions, losing unread messages and the old filter but retaining the receiver's actual rows as stale. |

`Exact` compares a settled receiver with the request and policy. With `DEFER`,
untouched prefixes still reflect the last evaluation, not a full resend that
the peer has not requested. `Closed` checks the initial gate even before
settlement; `Gated` keeps an unrequested family unopened and without an answer
owed. `Withdrawn` checks the record for a missed membership withdrawal,
the admitted view after repair, and explicit removal inside a refresh.
`Ordered` checks permission to release, the live rows at each marker and the
initial End-of-RIB before a bracketed refresh.

A refresh during selection waits for release. If the family becomes sendable
first, the request unlocks the initial table. If it remains withheld at
release, the receiver expects an empty End-of-RIB, then a separate BoRR and
EoRR. `SeparateAnswer` grants two successful writer visits and checks that
the receiver saw both brackets in order, even if the family never unlocks.

`Completes` checks bounded progress from every reachable state after local
holds and any required timer have ended. Drain an unread slot and grant a
successful table and marker admission. The receiver must then have its
initial End-of-RIB without another peer event, even if it never sends its
membership, filter or refresh. This assumes timer service, release of local
holds and a reader that resumes. It does not prove scheduling fairness.

## Where the rules come from

| Rule | Source |
|---|---|
| `Closed`, `Gated` | RFC 5291 §6 for an outbound filter, RFC 4684 §6 for Route Target membership |
| `Exact`, `Withdrawn` | RFC 4271 §9.1.3, RFC 5291 §6 and RFC 4684 §6. That a `DEFER` filter applies to later changes at once: our own documentation only, [receive-side Prefix ORF](../../docs/reference/configuration.md#receive-side-prefix-orf-rfc-52915292) |
| `Ordered` | RFC 4724 §4.2 for the table before End-of-RIB, RFC 7313 §4 for End-of-RIB before a refresh answer. That End-of-RIB to a helper waits for its outbound filter: our own [RFC notes](../../docs/reference/rfc-notes.md#rfc-5291--rfc-5292--outbound-route-filtering-address-prefix-orf) only, which derive it from RFC 4724 §4.2 |
| `SeparateAnswer` | RFC 7313 §4: no BoRR before End-of-RIB. FRR 10.7.1 also keeps such a request and answers it after End-of-RIB |
| `Completes` | RFC 4684 §6: a wait for Route Target membership needs an upper bound, by default 60 seconds. That ours is always 60 seconds, and the same limit for an outbound filter: our own RFC notes only |

## Negative controls

Each control changes one decision. The [script](check.sh) requires TLC exit
12 and the named invariant violation. A timeout or unrelated failure fails
the recipe.

| Change | Expected violation |
|---|---|
| Open on `DEFER` (`b13ef1e4e`) | `Closed` |
| Open a gated ORF family on an operator refresh (`Omit = "operator"`) | `Gated` |
| Send an empty initial marker to a helper still waiting for its ORF table (`5c1bd9326`) | `Ordered` |
| Expire a completed RTC wait before selection publishes membership (`13eba380b`) | `Ordered` |
| Forget the table wait on a late unlock during a hold (`9524d7ea7`) | `Ordered` |
| Absorb the withheld refresh into the initial marker | `SeparateAnswer` |
| Answer the withheld refresh before the initial marker | `Ordered` |
| Omit BoRR from the withheld answer | `SeparateAnswer` |
| Use a sibling's membership when projecting the shared table | `Exact` |
| Forget a withdrawal while the writer is full and resync is already due | `Withdrawn` |
| Send EoRR before refresh announcements | `Ordered` |
| Keep waiting for a silent RTC peer after timeout | `Completes` |

## Action map and limits

TLC checks the model, not the implementation. The map is manual. Paths below
are relative to `crates/rib/src/manager/` unless they start with `crates/`.

| Action | Rust path |
|---|---|
| `Open`, `Unlock` | `peer_lifecycle.rs` registers initial ORF and RT membership holds and sends the initial table. `update_groups.rs::handle_peer_family_sendable` preserves a held marker before regrouping. |
| `Membership`, `Stage`, `Change` | `mod.rs::set_rt_membership` publishes the new membership. `update_groups.rs::apply_rtc_membership_delta_to_grouped_member` sends the difference. If the writer refuses it, the old view is captured under the old membership. Keys leaving membership of a dirty member are recorded in `pending_extra_withdraws`. |
| `Complete`, `Expire`, `Release` | `mod.rs::rtc_membership_complete`, `expire_eor_holds`, `release_orf_eor_hold`; `eor_hold.rs::rt_membership_completed_while_deferred`; `selection_deferral.rs` rebuilds membership before `publish_rebuilt_rt_memberships`. |
| `Defer`, `Touch`, `Request` | `distribution/mod.rs::handle_peer_orf_update`, `distribution/unicast.rs` and `route_refresh.rs::send_route_refresh_response_with_readiness`. A live first response can supply the initial table instead of sending BoRR; a request recorded during deferred registration is answered after that table, outside the model. |
| `Plain`, `Operator`, `Release` | `selection_deferral.rs::finish_selection_marker_peer` settles the marker before `finish_selection_refresh`. `distribution/mod.rs::owe_operator_refresh` marks an operator command owed only for families not behind the peer's ORF gate; it leaves an RTC membership wait untouched and does not reopen an unrequested ORF family. See `tests/selection_deferral_orf_edges.rs::withheld_orf_family_refreshed_under_selection_keeps_its_refresh_markers` and `tests/refresh.rs::an_operator_refresh_respects_the_outbound_filter`. |
| `Queue`, `Read` | `route_refresh.rs` stages explicit withdrawals against the real advertised view. `eor_hold.rs` retains refused markers. `crates/transport/src/session/outbound.rs::send_route_update_slice` orders frames. The receiving table is an independent observer. |

A client without a group whose VPN table is still owed whole, beside a
labeled one, is outside the model: `mod.rs::set_rt_membership` starts its own
scan over and sends nothing itself. Its End-of-RIB waits for that scan.

For a paged first table, the private RT-Constrain table goes first.
Before the VPN turn, `Membership` changes the wanted view but the writer
has admitted no VPN keys. The VPN turn reads the current view. The model's
`Stage` can retain extra candidates in this interval; none can withdraw a
key the writer never received. The model does not order different families.

VPN filters the shared table per member. EVPN uses the same membership test
but a private view with RTC. Labeled unicast uses neither gate. Only IPv4 and
IPv6 unicast negotiate Address-Prefix ORF; those sessions do not share the
filtered table. See the [protocol notes](../../docs/reference/rfc-notes.md).

The runs explore finite states without a bound on the number of inputs.
The model collapses filter syntax, RT matching, best path selection and wire
encoding into key sets. It separates data from a refused initial marker but
not packets within one admitted operation. It covers Enhanced Route Refresh,
not legacy marker variants. It omits collisions, retained inbound RTC paths,
the restarting peer's RTC exemption, Add-Path, overlapping families and
resource limits beyond writer refusal. It starts after outbound registration:
a refresh recorded while registration is deferred is answered separately
after the initial End-of-RIB, which the model does not split from the first
table. It also omits the wait for route
sources that may still send routes, which has [its own model](../eor-wait/README.md).
It does not model time in seconds.
