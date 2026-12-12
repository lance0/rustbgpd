# ADR-0145: Weight large FlowSpec rules in outbound queues

**Status:** Accepted
**Date:** 2026-12-12
**Amends:** [ADR-0099](0099-update-groups-v2.md)

## Context

A peer that stops reading can retain several versions of a route. In a
private export with 1,024 rows per batch, a queued IPv4, EVPN or VPN row
cost about 150 bytes. A FlowSpec rule with a destination prefix, 16 ports
and eight packet-length ranges cost 688 bytes. These figures measure the
allocation released by draining the queue, with the advertised table intact.

We rejected a blanket byte limit because it would cut healthy EVPN peers'
headroom to about 28,000 rows at 150 peers. A restart can queue 50,000.

## Decision

Keep the existing pool of 16,777,216 credit units, divided among registered
peers with the same floor and ceiling. Each ordinary private row costs one
unit, except large global and VPN FlowSpec announcements and withdrawals.
Both directions retain the rule.

For a rule, estimate heap bytes H from the capacity of the component vector
and the capacities of its numeric and bitmask term vectors, multiplied by
their respective element sizes. This visits components, not individual
terms. Up to 128 heap bytes cost one unit. Above that, charge
`ceil((80 + H) / 128)` units, allowing 80 bytes for the row itself.
The 32-term example costs six units on 64-bit Linux. The sender records the
charge on each final envelope and refunds that same amount on drop, even
if the session has consumed part of the payload.

## Consequences

At 150 peers, one peer can queue about 18,500 such rules instead of 111,000.
Large rules also spend credit available to other families on that peer.
When the peer runs out, the RIB owes the FlowSpec family and sends the
current difference once credit returns. Whole-table operations still use
their separate per-peer latch.

The costliest shape per unit is a rule just within the one-unit limit, such
as a destination prefix, a protocol and a port: about 208 bytes for one
unit. With 150 peers that stop reading, that is a calculated 3.25 GiB of
queued rules, the same as before this change.

The credit does not cover recovery. A recovering peer can hold at most one
whole-family FlowSpec message on top of its credit, as large as the rules
that changed, up to the whole table. With the 32-term rules above, a peer
that reads briefly and stops again held 24 MiB in a measured run with
16,384 rules and 56 MiB with 65,536, against 12.8 MiB of credit. For 150
such peers that is a calculated 3.5 GiB and 8.2 GiB, down from 12.3 GiB and
17.1 GiB. The message itself is the same size as before this change.

This limits ordinary queue growth, not process memory. A pass admitted
below the limit may cross it. Earlier charges survive changes in peer count.
The advertised table, shared attributes and spare batch capacity do not
scale with this estimate. In particular, lowering VPN queue credit would
leave the cost of a healthy peer's advertised table unchanged.
