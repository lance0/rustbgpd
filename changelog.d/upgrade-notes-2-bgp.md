### Upgrade notes

- **BGP: changes that can remove or add routes.**
  - **Firewalls and QoS:** BGP and BFD packets now request DSCP CS6 (network
    control) over IPv4 and IPv6. Check that both paths admit it. No setting
    turns it off. BMP and RTR keep the system default.
  - **IPv6 next-hop self:** set `local_ipv6_nexthop` on iBGP neighbors and
    route-server clients that get IPv6 unicast routes with next-hop self, unless
    the session itself uses a global or unique-local IPv6 address. Without it,
    rustbgpd now withholds and withdraws these routes; before, it sent them with
    the received next hop. A link-local session can use its own address if both
    sides negotiated Link-Local Next Hop.
  - To find withheld routes, look for reason `missing_ipv6_next_hop` in
    `bgp_exact_export_rejections_total` and the log warning
    `session cannot export routes with this next hop`. `rustbgpd --check` warns
    about static neighbors on IPv4 transport (`--strict` exits 1). Check by
    hand: policies that match only certain routes, chains with `.rpol`,
    link-local sessions and `[[dynamic_neighbors]]`.
  - An import policy that sets next-hop self on IPv4 routes from an IPv6 session
    without Extended Next Hop now keeps the received next hop, also in the FIB.
    If peers cannot reach it, set an IPv4 address with `set_next_hop`, or set
    next-hop self in the export policy of the IPv4 sessions.
  - **Your own address as next hop:** routes received with it are now withdrawn
    in every family, before import policy. This covers the session's local
    address, its `[global] listen_addresses` entry and `local_ipv6_nexthop`,
    also as the second address of an IPv6 pair. Have the neighbor send a
    reachable gateway. Sessions with the same address at both ends are exempt.
  - Unicast prefixes inside `224.0.0.0/4` or `ff00::/8` are no longer accepted.
    One that replaces an accepted route withdraws it.
  - `rbgp rib received PEER --rejected` lists unicast routes rejected by these
    two rules: reason `treat_as_withdraw`, detail `local_next_hop` or
    `multicast_destination`. The log says
    `local next hop; treating affected routes as withdrawn`.
  - IPv4 routes that an iBGP peer sends without NEXT_HOP are now withdrawn;
    before, rustbgpd used the peer's address. The session stays up, and
    `bgp_update_malformed_causes_total` counts reason `missing_well_known`.
- **Route servers.**
  - Clients now receive routes that another client sent with `NO_ADVERTISE`,
    including `BLACKHOLE` with `NO_ADVERTISE` unless `honor_blackhole` is on.
    A route is still withheld when import or export policy, or
    `honor_blackhole`, adds `NO_ADVERTISE`, even if the sender already
    attached it. To keep withholding them, set `interpret_rfc1997 = true` on
    the clients or their group. This also withholds `NO_EXPORT` routes and
    resets those sessions; earlier releases accept it, so you can set it
    before the upgrade. To withhold only some of these routes, deny them in
    export policy.
  - With `next_hop_ownership = "strict_peer"`, IPv6 routes that were rejected as
    `unverified_link_local_companion` are accepted if the global next hop is the
    member's session address. Check that `max_prefixes` has room. A foreign
    global next hop is now `foreign_next_hop`, except on IPv6 link-local
    sessions.
- **Restarts and session ends.**
  - When a neighbor returns with the Forwarding State bit clear for a family,
    that family's stale routes are now removed at once. Long-Lived Graceful
    Restart has its own bit, which works the same way. Many routers clear the
    bit after a plain connection loss.
  - Find such neighbors by `peer did not preserve` in the log. Set the bit there
    only if forwarding survives, for example with FRR
    `bgp graceful-restart preserve-fw-state`. See
    [restart behavior](../docs/reference/rfc-notes.md#all-gr-families-retained).
  - If you match log text, `peer did not preserve` replaces
    `re-established session does not list` and `re-established session omits`.
    The `peer down during` messages are now
    `graceful restart retention ended without End-of-RIB` and
    `LLGR retention ended without End-of-RIB`.
  - Update alerts and peer settings that match Administrative Shutdown (6/2),
    such as BIRD's `disable after cease`. Removing a neighbor now sends Peer
    De-configured (6/3), inside Hard Reset (6/9) with Notification Graceful
    Restart. A change that rebuilds a static session sends Other Configuration
    Change (6/6), without Hard Reset. Disabling a neighbor, stopping the daemon,
    and reconnecting a dynamic neighbor after a peer-group change still send
    6/2.
  - If `[inbound_admission]` is enabled, each inbound connection that may
    replace an Established dynamic neighbor after Graceful Restart now counts
    against `rate_per_minute` and `burst`. Check that they leave room.
- **Policy.**
  - After a reload that changes export policy, wait for `converged` in
    `rbgp config last-reload` before you rely on it. From 10,000 unicast routes,
    clients outside update groups (such as those with Add-Path send,
    `orr_vantage`, conditional advertisements, or a policy that reads the
    client's address, ASN, peer group or neighbor set) get the change in pages,
    one client after another. Until then a client can keep routes the new policy
    denies, and its ROUTE-REFRESH waits. `converged` does not prove that peers
    received the updates. See
    [policy changes](../docs/reference/rib-lifecycle.md#policy-or-config-change).
  - Where export policy and a route-server control community both prepend, the
    control now repeats the leftmost ASN from before the policy. For path
    `65010 64510`, a policy prepend of `64496` and `RS:102:65001`, AS 65001 gets
    `65010 65010 64496 65010 64510`, not `64496 64496 64496 65010 64510`. Check
    AS-path filters and remove workarounds. The `rs_control_prepend` step of
    `rbgp rib --prefix PREFIX advertised PEER --explain` shows the path.
  - An `.rpol` term that sets the next hop to `self` or an IPv6 address and then
    to an IPv4 address now applies the first one on IPv6 unicast routes. Before,
    neither applied. `rbgp policy stats` shows an extra row for it.
  - Rerun `rbgp policy check` if tests assert the removal of a raw route target
    or route origin. They now match any encoding of it, so `not removed` can
    fail and `removes` or `only removes` can pass. Live routes are not affected.
  - With `prefix_orf_receive`, a `REMOVE` with an invalid length range now
    clears the neighbor's whole prefix filter for that family. Export policy
    still applies. A `DEFER` with no accepted filter type no longer replays the
    table.
- **RPKI, BMP and MRT.**
  - The daemon now refuses the whole transfer of an RTR v2 cache, VRPs included,
    if an ASPA record lists the customer as its own provider. It keeps the held
    data until that expires. The log says
    `RTR ASPA PDU with invalid provider list` and names the ASN; the cache gets
    Error Report code 9.
  - `rbgp rpki aspa` and `LookupAspa` list provider AS 0 only if no cache names
    another provider. AS 0 alone still means no providers.
  - After a lost Loc-RIB change, the daemon reconnects to each BMP collector
    that monitors `loc_rib` and sends a new dump. Its `rib_in_pre` and
    `rib_out_post` views on that connection start empty.
  - BMP Peer Down with reason 2 and FSM code 0 does not prove a BGP flap. The
    daemon also sends it to restart a collector's view, or after a session's own
    Peer Down was lost. The OPEN in the Loc-RIB Peer Up now also lists extended
    messages, and IPv6 next hops for IPv4 unicast and VPNv4.
  - `rustbgpd --check-mrt` also starts a new session at an enhanced route
    refresh marker with a changed AS number width. In its text, the AS number,
    reason and record describe only the first refused UPDATE. A neighbor in
    `unmatched_peers` can still be configured. JSON keys and exit codes are the
    same.
