# ADR-0107: Route-server NEXT_HOP ownership

**Status:** Accepted — the strict-peer pilot shipped as the opt-in
`next_hop_ownership = "strict_peer"` neighbor / peer-group knob
(requires `route_server_client = true`), enforced pre-policy on the
decoded wire identity with exact-identity replacement withdrawal; the
implementation-gate invariants below are pinned by unit, session, and
config tests. A real IXP pilot transcript remains the outstanding gate
item before the deferred `same-AS` / `explicit-authorized` modes are
considered.
**Date:** 2026-07-15 (accepted 2026-07-17;
[amended 2026-12-28](#amendment-2026-12-28-global-next-hop-with-a-link-local-companion))

## Context

RFC 7947 requires a route server to preserve `NEXT_HOP`, because it brokers
reachability but does not forward traffic. That transparency also amplifies a
bad client announcement: RFC 7948 section 4.8 describes how one member can
redirect traffic to another member's address and recommends an ownership
check on received next hops.

rustbgpd currently provides transparency, not ownership enforcement. Its
unicast receive and route-server export pipeline is:

1. decode the wire `NEXT_HOP` or `MP_REACH_NLRI` next-hop tuple;
2. evaluate import policy against that original decoded value;
3. permit import policy to rewrite the next hop;
4. store the resulting next hop on the accepted route; and
5. preserve that stored value on transparent route-server export unless
   export policy supplies another rewrite.

Within an UPDATE evaluation the decoded value is the immutable wire input, but
it is not retained separately after an accepted import rewrite. Import policy
can match or rewrite a next hop; a rewrite does not prove that the advertising
client owns it. No built-in ownership gate performs this validation today.

## Decision

### 1. Pilot an explicit, fail-closed strict-peer mode

Design the first implementation as an opt-in mode, called `strict_peer` in
this ADR only. That name is conceptual, not shipped configuration syntax. The
pilot accepts a unicast announcement only when every address component in its
wire next-hop identity belongs to the advertising session itself.

This deliberately narrow rule is not a claim that address equality is the
only valid IXP policy. RFC 7948 explicitly permits an organization to use a
different connection in the same AS. Two broader modes remain deferred:

- **same-AS:** allow an address owned by another established session whose
  OPEN-negotiated ASN equals the advertising session's negotiated ASN; and
- **explicit-authorized:** allow an operator-approved address relationship.

Both require an immutable, generation-consistent authoritative fleet
inventory. Its authority is the ASN negotiated from OPEN and the address
identity bound to each live session generation. A configured wildcard ASN and
the route's `AS_PATH` are never ownership evidence.

### 2. Define the complete wire identity

The check must operate on the decoded wire form, not a lossy `IpAddr` alone:

- classic IPv4 unicast has one IPv4 `NEXT_HOP` address;
- IPv6 unicast can carry one global IPv6 address or a global plus link-local
  pair;
- RFC 8950 IPv4-over-IPv6 uses the same 16- or 32-octet IPv6 forms; and
- a link-local primary or companion is identified by address plus interface
  scope. The same `fe80::/10` value on two interfaces is not one identity.

The strict pilot rejects any form whose complete identity cannot be mapped to
the advertising session. In particular, it must not silently discard or
ignore an unverified link-local companion. The later inventory must preserve
primary/companion structure and scope rather than flattening addresses.

### 3. Enforce before import policy and preserve replacement semantics

Future enforcement inspects the immutable decoded wire value before import
policy can rewrite it. A policy rewrite cannot turn an unauthorized input into
an authorized one or obscure what was checked.

The gate follows existing pre-policy replacement behavior. If a rejected
announcement replaces an accepted route, remove the exact prior
`(prefix, path_id)` identity. A first-seen rejection emits no withdrawal.
This prevents a rejected replacement from leaving stale reachability while
remaining correct for Add-Path.

### 4. Use one bounded reason vocabulary

Metric, event, log, and import-explain output use one typed, low-cardinality
reason vocabulary. Explain identifies the decision as a **pre-policy next-hop
ownership rejection**, not an import-policy denial.

Metrics may label only the typed reason. Observed peer, prefix, next-hop tuple,
scope, and session generation belong in structured event/log fields and must
never become metric labels. Inventory-unavailable or generation-mismatch
cases fail closed when an ownership mode is enabled.

### 5. BLACKHOLE is not an ownership bypass

RFC 7999 does not grant a next-hop-ownership exception. A BLACKHOLE
announcement is accepted only when all three checks hold: next-hop address
authorization, prefix authorization, and explicit operator agreement to honor
BLACKHOLE on that session. A community alone cannot bypass the ownership
gate.

### 6. Keep the feature in the route-server niche

This is an ingress authorization check, not a reachability oracle. It will not
perform FIB or recursive-next-hop resolution, ARP/ND inspection, PE behavior,
ordinary route-reflector/iBGP enforcement, or broad AFI/SAFI expansion. The
pilot covers only the shipped IPv4/IPv6 unicast route-server forms above.

## Implementation gate

Before the strict pilot, specify the advertising session's immutable identity
snapshot, generation handoff, and removal behavior. Before either broader
mode, specify the authoritative fleet inventory's producer and atomic view at
UPDATE evaluation. Then prove:

1. every wire form and scoped identity above is accepted or rejected without
   normalization ambiguity;
2. policy rewrites occur only after ownership succeeds;
3. a rejected replacement removes only its exact prior identity;
4. same address/different interface and same configured wildcard/different
   negotiated ASN cannot cross-authorize; and
5. all observability surfaces share the same bounded reason.

Do not expose a configuration key until those invariants and a real IXP pilot
transcript are load-bearing tests. Same-AS and explicit authorization remain a
separate decision after the strict pilot.

## Consequences

- Operators have an honest map of today's transparent-but-unchecked behavior.
- A small strict pilot can close the common hijack case without pretending to
  support legitimate alternate next hops prematurely.
- Same-AS traffic engineering remains possible by design, but waits for the
  inventory needed to authorize it safely.
- The future hot-path check is bounded lookup work; inventory publication and
  generation consistency carry the main implementation complexity.

## Amendment (2026-12-28): global next hop with a link-local companion

Section 2 rejects every global plus link-local pair. That blocks ordinary
members: on a shared IPv6 LAN, BIRD and FRR send exactly this form (RFC 2545
section 3), for IPv6 unicast and for RFC 8950 IPv4 unicast. A route server
whose configuration comes from `rs-config-render` rejected nearly every IPv6
member route.

The reason for the rejection was that a member could combine its own global
address with another member's link-local address, and that the route server
would pass both on. Since then export forwards a companion only between
sessions bound to the same interface, and only an IPv6 link-local neighbor
can be bound to an interface. A session with a global or unique local address
has no use for the companion.

The strict check now treats a pair by the session's own address:

- On a session with an IPv4, global or unique local address, the primary next
  hop must equal the session address. The companion does not decide. When the
  route is accepted, the companion is removed before import policy, and the
  route is stored, compared, retained and exported with the global address
  alone. A foreign global next hop is rejected as `foreign_next_hop`, with or
  without a companion.
- On an IPv6 link-local session, a global plus link-local pair is still
  rejected as `unverified_link_local_companion`, because export could forward
  that companion to another member on the same interface. This reason now
  occurs only there.

Removing the companion is deliberate: the check proves nothing about it.
Ignoring it in the check alone would keep an unverified address in the RIB,
in Loc-RIB BMP messages and in MRT table dumps, and a warm-restart snapshot
refuses any route that has one. A live BMP pre-policy Route
Monitoring message is the member's own UPDATE and still shows both
addresses; a message built from stored routes shows only the global one.

Sections 3 to 6 are unchanged. Without `next_hop_ownership`, companions are
stored as before.

## References

- RFC 2545, section 3: <https://www.rfc-editor.org/rfc/rfc2545.html>
- RFC 7947, sections 2.1 and 2.2.1: <https://www.rfc-editor.org/rfc/rfc7947.html>
- RFC 7948, sections 4.2.1.3 and 4.8: <https://www.rfc-editor.org/rfc/rfc7948.html>
- RFC 7999, sections 3.3 and 6: <https://www.rfc-editor.org/rfc/rfc7999.html>
- RFC 8950, section 3: <https://www.rfc-editor.org/rfc/rfc8950.html>
- [ADR-0039](0039-transparent-route-server.md), transparent route-server mode
