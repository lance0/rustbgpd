# ADR-0149: Opt-in ranking by RPKI and ASPA validation state

**Status:** Accepted (supersedes part of ADR-0034, ADR-0049 and ADR-0148)
**Date:** 2026-12-29

## Context

[ADR-0034](0034-rpki-origin-validation.md) put RPKI origin validation into
unicast best-path selection ahead of LOCAL_PREF: Valid, then NotFound, then
Invalid. [ADR-0049](0049-aspa-verification.md) added ASPA after it, and
[ADR-0148](0148-aspa-preference-parity.md) reduced that step to "Invalid
last". Both steps started working when a configured cache delivered data.
There was no setting for either.

[RFC 8481 section 5](https://www.rfc-editor.org/rfc/rfc8481.html#section-5)
says the operator should be in complete control of any policy applied based on
the evaluation state, and that: "Absent specific operator configuration, policy
MUST NOT be applied." It also says automatic actions such as those from the
origin validation state extended community MUST NOT be applied unless
specifically configured by the operator. A ranking
ahead of LOCAL_PREF applies policy based on the state, so configuring a cache,
which asks only for the state, must not enable it.

[RFC 7115 section 5](https://www.rfc-editor.org/rfc/rfc7115.html#section-5)
says how the state is used in routing should be specified by the operator's
local policy. It suggests relative preference, names setting LOCAL_PREF or
mapping the state to an attribute evaluated after AS_PATH, requires
implementations to provide such options, and warns that an accepted Invalid
announcement often receives traffic anyway by longest match, whatever its
preference. It does not require an automatic ranking, though it advises, in
non-normative terms, that policy prefer Valid over NotFound over Invalid.
[RFC 6811 section 5](https://www.rfc-editor.org/rfc/rfc6811.html#section-5)
lists adjusting preference as a policy action. It urges utmost care when
considering Invalid routes and says that routing correctness can require
sharing the state with iBGP peers when the deciding property is local.
[Section 2](https://www.rfc-editor.org/rfc/rfc6811.html#section-2) says: "An
implementation MUST NOT exclude a route from the Adj-RIB-In or from
consideration in the decision process as a side effect of its validation
state, unless explicitly configured to do so."

Each router ranks from its own cache. An iBGP route can carry a community or
extended community based on the validation state (RFC 6811 section 5), but it
does not replace that local check: RFC 7115 section 5 says validity state
signaling SHOULD NOT be accepted from a neighbor AS and describes the local
scope of origin validity. [Section 6](https://www.rfc-editor.org/rfc/rfc7115.html#section-6)
warns that even caches in one AS can disagree. The following forwarding
loop is a consequence of our ranking rule, not an example from the RFC.

Two routers, two exits: R1 and R2 are iBGP peers in AS 65000. Exit A
(AS 65100) attaches to R2 and exit B (AS 65200) attaches to R1. Both advertise
prefix P with equal LOCAL_PREF and one AS in AS_PATH. Each router advertises
its direct route with next-hop self. Assume both routes stay visible, for
example through Add-Path. R1's cache has a VRP for
P that authorizes A's origin and not B's, so at R1 A is Valid and B is
Invalid. R2's cache authorizes B's origin and not A's, so at R2 B is Valid and
A is Invalid. With the ranking on, R1 prefers its iBGP route from A over its
directly connected eBGP route from B; A's next hop is behind R2, so R1
forwards to R2. R2 prefers its iBGP route from B over its directly connected
eBGP route from A; B's next hop is behind R1, so R2 forwards to R1. A packet
for P loops between them. With LOCAL_PREF alone in the same case, equal on
both paths, AS_PATH lengths tie and eBGP beats iBGP: R1 uses exit B and R2
uses exit A. Traffic can be asymmetric, but no packet loops. The test
`two_routers_with_different_caches_loop_only_when_ranking_by_validation` in
`crates/rib/src/manager/tests/orr/validation_ranking.rs` runs both settings.

For ASPA,
[draft-34 section 5.7](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-34#section-5.7)
recommends excluding Invalid routes and leaves the mitigation to the
operator. "Last, but eligible" is neither exclusion nor absence of policy.

## Decision

Selection ignores validation state unless the operator sets one key:

```toml
[rpki]
rank_by_validation = true
```

- The default is `false`. RPKI and ASPA states are still computed, kept
  current, shown, and matched by policy. A cache change can still move a
  best path through that policy.
- `true` restores the previous order exactly: RPKI (Valid, NotFound, Invalid),
  then ASPA (Valid and Unknown together, then Invalid), both ahead of
  LOCAL_PREF. Within one table, NotFound is the same for every path of a
  prefix, because coverage is a property of the prefix: with no covering VRP
  every path is NotFound, and with one every path is Valid or Invalid. Own
  routes and received aggregates use the same coverage rule. A final
  AS_SET has no origin to authorize and is Invalid if covered. ASPA
  Unknown can differ from Valid, for example between an iBGP and an eBGP path,
  and ties with it. In practice each enabled step only moves Invalid down.
- One key covers both steps. ASPA records arrive over the same RTR sessions
  as VRPs, so an operator would otherwise see one kind of state move routes
  and the other not, or see routes move after a cache starts to serve ASPA.
- The key applies to every place that orders IPv4 and IPv6 unicast paths:
  the Loc-RIB, per-client best paths, Add-Path, ORR, multipath and explain.
  Other families have no validation step.
- Like the rest of `[rpki]`, the key is read at startup. A live change would
  have to reorder every prefix and every client's paths in bounded steps for a
  setting that is chosen once. A reload that edits it reports a pending
  restart.
- The comparison takes the setting as an argument without a default. A caller
  that omits it does not compile.
- `ExplainBestPath` reports the setting.
- At startup and in `--check`, the daemon says so when a cache is configured,
  no neighbor's policy matches validation state, the ranking is off and an
  export policy may permit routes. A collector that exports nothing is not
  reported. This is not a counted warning: a looking glass that shows the
  states may run like that on purpose.
  `rbgp doctor` already warns when a policy does not reject invalid routes.

## Alternatives

- **Keep the ranking on and add an opt-out.** This keeps applying policy
  without operator configuration.
- **A key per state.** Two keys allow a combination, but no deployment is
  known that wants one step and not the other. Policy can express it. A second
  key can be added later without changing this one.
- **Make only the RPKI step opt-in.** ASPA would then apply policy unasked,
  with a weaker basis in its specification.
- **Exclude Invalid by default.** That is stricter policy without operator
  configuration, and [ADR-0123](0123-aspa-v27-mitigation-and-retention.md)
  still requires lossless retention before ASPA exclusion can be a default.

## Consequences

- Deployments that relied on the ranking without policy must act on upgrade.
  An Invalid route can win on LOCAL_PREF, AS_PATH length or a later step
  against a Valid one. The upgrade note says how to keep the old order and why
  an import policy that rejects Invalid is stronger.
- Deployments that reject Invalid and set LOCAL_PREF for Valid by policy,
  as the route-server example does, see no change.
- With the key off, paths that differ only in validation state can share an
  ECMP group.
- During a rolling upgrade, routers with different defaults can choose
  different exits. Reject Invalid origins and paths on every eBGP session,
  and RPKI-Invalid origins on iBGP sessions where caches can differ, before
  upgrading the first router; import policy does not cover locally added
  routes. If you depend on the old order, set the key on every router in the
  AS and use the same caches. Even then, routers may see an update at
  different times.
- The change in ADR-0148 (Valid and Unknown tie) stays, inside the opt-in
  step. Its default exclusion question stays with ADR-0123.
- The Lean model of the decision order takes the setting as a parameter, and
  its cases replay both settings through the implementation. Its pairwise
  states are independent inputs; paths of one prefix within one table do not
  have independent NotFound states.
