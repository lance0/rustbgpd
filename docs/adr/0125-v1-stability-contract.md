# ADR-0125: v1.0 stability contract

**Status:** Accepted (tagging remains evidence-gated; no tag is scheduled)
**Date:** 2026-08-04
**Decision recorded:** 2026-08-08
**Amended:** 2026-08-08 (DR1 revised: the external pilot is advisory
evidence, not a hard tagging gate); 2026-09-21 (the RFC 8212 posture pair is
promoted into the frozen config inventory — see the amendment below);
2026-10-19 (the inventoried role set has grown beyond the original count — see
the amendment below); 2026-12-28 (soaks on the candidate, security fixes that
cannot be compatible, and state files within 1.x — see the amendment below)

## Decisions recorded

The project owner accepted the contract with all eight decisions below. Each
is expanded in the section named in the last column.

| # | Decision | Recorded outcome | Where |
|---|----------|---------------------|-------|
| DR1 | Is at least one external pilot's incorporated feedback a hard tagging gate? | No (owner revision, same day as the initial yes). An external shadow pilot remains the strongest single piece of evidence and stays actively pursued — two weekly checkpoints, final semantic diff and support bundle, tested rollback, recorded feedback or explicit no-change finding — but it does not block the tag. If no pilot has completed when the remaining bars are green, the tag proceeds and the evidence summary discloses the pilot's absence plainly. | Evidence bar E1 |
| DR2 | How many archived soak receipts at RS/RR flagship shapes gate the tag? | Exactly two receipts, each at least 24 hours. Together they must cover route-server and route-reflector flagship shapes, a real SIGHUP file reload, and a max-prefix trip followed by timed restart. | Evidence bar E2 |
| DR3 | Does the tag require a comparative IRR-scale reload row against BIRD and OpenBGPD, or is the existing IXP matrix sufficient? | Yes, and the gate is satisfied by the published four-root IRR-scale comparison against BIRD 3.3.1 and OpenBGPD 9.1. | Evidence bar E3 |
| DR4 | RFC 8212 secure-by-default: activate per ADR-0119, or record a decision not to flip the default in 1.0? | Activate only the `config_epoch = 2` plus omitted-boolean cell after ADR-0119's representation and production-mutation proofs land. Epoch-less and epoch-1 omission remain permissive forever; explicit booleans retain their value. | Evidence bar E5 |
| DR5 | ADR-0122 open items: D2 (unary vs streaming Plan/Apply) and L1 (`--from-file` pledge) | Unary Plan/Apply is the permanent small-candidate path. The hidden `--from-file` aliases were removed from `config diff`, `config plan`, and `config apply` during v0.65 development. | Evidence bar E4 |
| DR6 | Are streaming Plan/Apply, `ListConfigHistory`, and `RollbackConfigTransaction` re-blessed into the frozen inventory at 1.0? | No. They remain outside the initial frozen inventory and may be added deliberately in a later 1.x minor. | Freeze scope |
| DR7 | Post-1.0 removal floor for inventoried surface | An inventoried surface deprecated in 1.x remains functional throughout 1.x and is removable no earlier than 2.0. | Deprecation policy |
| DR8 | Supported-versions window after 1.0 (SECURITY.md currently says "0.x") | Security fixes support the latest 1.x release. N-1 is a separate migration-compatibility promise, not a security-support promise. | Deprecation policy |

## Context

rustbgpd is public alpha. The README and `docs/v1-stable-contract.md` already
carry a deliberately narrow promise: a machine-pinned route-server /
route-reflector inventory (`docs/v1-stable-surface.json`, enforced by
`scripts/check-v1-stable-surface.py` and linked Cargo tests) is stable, and
everything else may change between minors with a CHANGELOG migration note.
The ROADMAP states that v1.0 is not on a timeline and that its intended
contract is narrower than the complete daemon surface.

Before this decision, the project had no definition of what *tagging v1.0*
would mean:
which surfaces the tag freezes, what evidence must exist before the tag is
honest, and what compatibility posture replaces the alpha
correctness-over-compatibility rule afterward. The project's development rule
is that every claim has a receipt (`docs/RECEIPTS.md`); a 1.0 tag is the
largest claim the project can make and deserves the same treatment.
ADR-0122 (compatibility-debt inventory) supplies the removal schedule and
lifetime policies this contract builds on.

This ADR accepts that contract. Acceptance changes no runtime behavior and
sets no tag date: the inventory freezes at the v1.0 tag only after the evidence
bar below is complete.

## Decision

### What v1.0 freezes

v1.0 promotes the existing machine-pinned inventory — not the whole daemon —
from a narrow v0.x promise to the project's versioned contract. The frozen
surface at the tag is exactly `docs/v1-stable-surface.json` as of the tagging
release, comprising:

- **Config schema for the pinned roles.** The stable
  `route-server-unicast` and `route-reflector-unicast` roles and the four
  scoped RR-only roles (BGP-LS, L3VPN, labeled-unicast, RT-Constrain) — the
  set at acceptance; the 2026-10-19 amendment lists the current roles — at
  field granularity: the inventoried stable fields, types, and the pinned
  effective defaults, under the existing compatibility rules (additive
  optional siblings allowed; removal, rename, type, default, required-set,
  or unknown-field-policy changes are breaking).
- **The blessed RPC sets.** The inventoried GlobalService, ConfigService,
  NeighborService, PolicyService, PeerGroupService, RibService, EventService,
  InjectionService, and ControlService methods, pinned by method name,
  streaming mode, and top-level request/response signature, plus the scoped
  RR-only RibService set. Additive fields and new RPCs remain allowed;
  removed field numbers and names stay reserved.
- **CLI verbs.** The inventoried stable command paths (path and command name
  only, per the existing scope rule), the versioned machine formats
  `rbgp-ribdiff/1` and `rbgp-ribsnap/1`, and the test-pinned JSON floors
  (neighbor detail, update-group comparison, support-bundle manifest v2).
- **Policy programs.** The machine-inventoried `.rpol` compatibility rule and
  pinned decision corpus: grammar additions are allowed, but an existing
  program's parse result, accept/reject result, or modification set is frozen.
- **The upgrade-exercise chain.** The contiguous consecutive-release fixture
  chain must extend to the v1.0 anchor, using the existing milestone-jump
  annotation if the release numbering jumps.

Explicitly **not** frozen at v1.0 (today's `explicitly_outside_v1` and alpha
classifications carry forward):

- Streaming config ingress (`StreamPlanConfigTransaction` /
  `StreamApplyConfigTransaction`), `ListConfigHistory`, and
  `RollbackConfigTransaction`, until deliberately re-blessed (DR6).
- The EVPN/VTEP/IRB alpha surfaces, `linux-dataplane`, BFD, gNMI, FlowSpec
  and EVPN injection, and the experimental Paths-Limit capability.
- Bench, soak, and harness internals; human-readable CLI output; metrics and
  events beyond the existing semantic rules (consumers ignore unknown
  additive fields and series).
- Commit-confirm and config-history on-disk formats. These are not present in
  `docs/v1-stable-surface.json`; their compatibility remains governed by the
  recovery-reader lifetimes in ADR-0122 and explicit migration notes rather
  than an unimplemented machine-pinned promise.
- The daemon remains free to add roles and surfaces in 1.x minors by adding
  inventory entries; blessing is always an explicit, reviewed act, never an
  implication of "shipped".

### The evidence bar for tagging

Each criterion states what it is, its honest current state, and whether it is
an open decision or already satisfied. The gap list below restates these as
a backlog.

**E1 — External pilot feedback incorporated (DR1).** At least one external
shadow deployment, run per the shipped shadow-pilot cookbook for two weekly
checkpoints at the pilot's normal refresh cadence. Archive the final semantic
diff and support bundle, test the rollback, and record the resulting change or
explicit no-change finding. Current state: zero external pilots; the tooling
(semantic diff engine, `rbgp diff`, incumbent adapters, cookbook) is complete
and unused in anger. This is the single largest gap between the receipts
culture and a 1.0 claim: every existing receipt is self-generated.
Revision (2026-08-08): E1 is advisory, not gating — see the DR1 row. The
pilot remains the highest-value outstanding evidence and the adoption
program continues to pursue it; a tag cut without it must disclose that
every receipt behind the contract is self-generated.

**E2 — Soak receipts at flagship RS/RR shapes (DR2).** Exactly two archived
receipts of at least 24 hours each against the precommitted acceptance gates
(`docs/soaks/soak-acceptance-gates.md`). Together the two receipts must cover
route-server and route-reflector flagship shapes, a real SIGHUP file reload,
and a max-prefix trip followed by timed restart. Current state: satisfied —
the two qualifying receipts exist and are green, both at git `a88666c4`:
run `soak-rs-flagship-20260816T062037Z`
(`docs/soaks/soak-rs-flagship-24h.md` — route-server flagship, 48
barrier-verified SIGHUP reloads, six max-prefix trip/timed-restart chains)
and run `soak-rr-flagship-20260817T063821Z`
(`docs/soaks/soak-rr-flagship-24h.md` — route-reflector flagship, reflection
under churn closed by an exact terminal reflected-delivery verification).
The earlier red dry-run attempts and their fixes (#1692, #1694) are
preserved as evidence and do not count toward the two; the six remaining
gate guarantees with no soak injection stay post-1.0 work.

**E3 — Comparative reload evidence at IRR scale (DR3).** The IXP receipt
matrix (700 clients × 400,400 routes vs BIRD 3.3.1 and OpenBGPD 9.1) exists
and publishes losses alongside wins. This gate is satisfied by the four-root,
counterbalanced IRR-scale reload comparison at 320 members × 183,040 routes
and 3,218,965 filter entries against BIRD 3.3.1 and OpenBGPD 9.1. The receipt
publishes rustbgpd's fan-out and memory losses alongside the grouped-control
win; it is indexed in `docs/RECEIPTS.md` and
`docs/perf/irr-reload-comparison-2026-08.md`.

**E4 — Compatibility debt executed (DR5).** The ADR-0122 scheduled removals
land before the tag. L1, A2, and the frozen v1/v2 commit-confirm plus legacy
history readers are removed. Unary Plan/Apply
remains the permanent small-candidate path. The hidden `--from-file`
compatibility aliases on
`config diff`, `config plan`, and `config apply` were removed during v0.65
development. L1, L3, A1, A2, C1, D1, and D3 are complete; the scheduled
v0.65 removals are finished.

**E5 — RFC 8212 secure default (DR4).** Opt-in enforcement is shipped and
receipted (ADR-0112, M95). ADR-0119's config-epoch representation and every
named production-mutation proof landed, and activation shipped in #1666:
`config_epoch = 2` with the boolean omitted now resolves to effective `true`
with source `epoch_2_default`. Legacy and explicit epoch-1 omission remain
effective `false`, explicit booleans retain their value, and the M95 FRR/BIRD
presence lab runs on the activated cell.

**E6 — Security and fuzz posture line items.** Current state, largely
satisfied: the exact fail-closed 19-target fuzz inventory runs in PR CI with
the nightly libFuzzer campaign; `cargo audit` runs daily; private
vulnerability reporting is enabled with a stated response timeline. Remaining
for the tag: SECURITY.md's supported-versions table gains a latest 1.x
security-support row (DR8), and release artifacts keep the documented
glibc-floor build discipline.

**E7 — Upgrade chain to the anchor.** Already-working machinery: the tagging
release extends the consecutive-release fixture chain to the v1.0 anchor and
`scripts/check-v1-stable-surface.py` stays green. Satisfied by the existing
release process; listed so the tag cannot skip it.

### Post-1.0 deprecation policy

At the tag, the alpha correctness-over-compatibility posture ends **for the
frozen inventory only**:

- **Frozen surface:** a deprecation is announced in a 1.x minor with a
  CHANGELOG entry and migration note, remains functional for the rest of 1.x,
  and is removed no earlier than 2.0 (DR7). This supersedes, for inventoried
  surface, the current two-minor / 90-day floor. 2.0 is the contract major
  the existing rules already require for breaking inventory changes.
- **Non-inventoried surface:** the ADR-0122 lifetime policies continue
  unchanged — retired-config-key pointers live three minors, rolling-upgrade
  fallbacks support N-1, and unlisted surfaces may still change between
  minors with a migration note. 1.0 does not silently widen the promise.
- **Migration aids and security support:** upgrade compatibility covers the
  current and immediately previous minor release, as today. Security fixes
  support the latest 1.x release. These are deliberately separate promises
  (DR8); N-1 migration compatibility does not imply N-1 security support.
- New compat retentions keep adding rows to the ADR-0122 inventory in the PR
  that introduces them; that inventory remains the single ledger post-1.0.

### Gap list

The actionable backlog seed: criterion → current state → what closes it.

| Criterion | Current state | Closes the gap |
|-----------|---------------|----------------|
| E1 external pilot | Zero pilots; cookbook + tooling shipped, unused externally | Advisory since the 2026-08-08 DR1 revision — pursue per the shadow-pilot cookbook (weekly checkpoints, semantic diff, support bundle, tested rollback, recorded feedback); absence is disclosed at tag time, not blocking |
| E2 RS/RR soaks | **Satisfied:** two green 24 h receipts archived — route-server flagship (SIGHUP reload + max-prefix trip/timed restart) and route-reflector flagship (reflection under churn) | Keep the receipts and their artifacts indexed in `docs/RECEIPTS.md`; the six remaining uninjected gate guarantees stay post-1.0 |
| E3 comparative IRR row | **Satisfied:** four-root same-harness comparison against BIRD and OpenBGPD publishes wins and losses | Keep the published receipt linked from the evidence index |
| E4 debt schedule | **Satisfied:** L1, L3, A1, A2, C1, D1, and D3 are complete; the scheduled v0.65 removal batch is finished | Keep ADR-0122 as the compatibility-debt ledger and apply its recorded lifetime policies to future entries |
| E5 RFC 8212 | **Satisfied:** ADR-0119's representation and every named production-mutation proof landed, and #1666 activated the epoch-2 omitted cell to effective `true` (`epoch_2_default`) with M95 rerun on it | Keep activation isolated to that one cell — epoch-less, epoch-1, and explicit booleans stay frozen by the ADR-0119 matrix |
| E6 security posture | Fuzz/audit/reporting in place | SECURITY.md 1.x supported-versions row; keep artifact build floor |
| E7 upgrade chain | Chain contiguous through the current anchor | Extend to the v1.0 anchor at tag time (existing process) |
| DR6 re-bless list | Streaming ingress, history/rollback RPCs outside v1 | Deliberate re-bless review for each, or defer to a 1.x minor |

## Amendment (2026-09-21): the RFC 8212 posture pair joins the config inventory

`Config.config_epoch` and `Global.ebgp_requires_policy` are promoted from
`explicitly_unstable_roots` (`outside_v1`) into the stable field lists of
`Config` and `Global` in `docs/reference/v1-stable-surface.json`, and
`ConfigEpoch` joins the pinned stable types.

Why now: the exclusion dated from the ADR-0119 representation work, when the
omission default was still moving. That transition is settled — E5 above is
satisfied, activation shipped, and DR4 fixes the matrix (epoch-less and
epoch-1 omission permissive forever, epoch-2 omission secure, explicit
booleans keep their value). Meanwhile every shipped stable-role example and
every archived upgrade fixture sets `ebgp_requires_policy` because
`rustbgpd --check --strict` asks for an explicit posture, so a config written
purely from the promised field set could not pass the project's own strict
check. Promoting the pair closes that gap.

What is promised: the presence, type, and meaning of both fields, and the
epoch/omission/explicit-value matrix. The default is contextual — omission
resolves through `config_epoch` — so it is pinned by the inventory's
`config.contextual_posture` entry, which names the existing ADR-0119 matrix,
legacy-advisory, and schema-representation tests; the checker requires each to
stay live and to keep asserting its cell. No second matrix is added.

What does not change: runtime resolution, the `--check --strict` readiness
advisory for legacy omission (no iBGP-only exemption), raw-presence retention,
canonicalization, and the restart-required boundary. The rest of `Global` and
`Config` is not promoted by implication.

## Amendment (2026-10-19): the current role set

The "four scoped RR-only roles" under *What v1.0 freezes* were the inventory
when this ADR was accepted. The role list in
`docs/reference/v1-stable-surface.json` now holds three stable roles and five
scoped RR-only roles:

| Classification | Role | Families |
|---|---|---|
| Stable | `route-server-unicast` | IPv4/IPv6 unicast |
| Stable | `route-reflector-unicast` | IPv4/IPv6 unicast |
| Stable | `flowspec-controller` | IPv4/IPv6 FlowSpec |
| Scoped RR-only | `route-reflector-bgp-ls` | BGP-LS, BGP-LS-VPN |
| Scoped RR-only | `route-reflector-l3vpn` | VPNv4/VPNv6 unicast |
| Scoped RR-only | `route-reflector-labeled-unicast` | IPv4/IPv6 labeled unicast |
| Scoped RR-only | `route-reflector-rtc` | RT-Constrain |
| Scoped RR-only | `route-reflector-evpn` | L2VPN EVPN, route Types 1–5 only |

`flowspec-controller` is the controller boundary defined by
[ADR-0139](0139-flowspec-controller-contract.md), which supersedes this ADR's
FlowSpec exclusion for that boundary only. `route-reflector-evpn` covers
receiving, reflecting and querying EVPN Types 1–5; Type 6, local EVI, Ethernet
segment, VTEP, IRB and dataplane behavior stay in the alpha `evpn` role. The
`evpn`, `linux-dataplane` and `paths-limit` roles remain alpha or experimental.

The decision itself is unchanged: the frozen surface is exactly the inventory
as of the tagging release, and adding a role is an explicit, reviewed act. The
table records the set on this date; the inventory remains authoritative.

## Amendment (2026-12-28): soaks, security exception and state files

The project owner decided three open points before the first candidate.

- **Soaks (E2).** Four 24-hour soaks gate the tag instead of two: route server,
  route reflector, EVPN route reflector and configuration reload. They run on
  the release candidate. 1.0.0 may then differ from that candidate only in
  version numbers and text, which the
  [release checklist](../project/release-checklist.md#from-the-candidate-to-100)
  checks with a diff. The receipts named under E2 stay as history and no longer
  satisfy it.
- **Security fixes (deprecation policy).** A security fix may break a frozen
  surface within 1.x, but only if no compatible change can remove the
  vulnerability. The advisory gives the migration steps. Any other breaking
  change still waits for a new major version.
- **State files.** From 1.0.0, a newer 1.x release reads or migrates the durable
  state that an older 1.x release wrote for the stable roles. The
  [contract](../reference/v1-stable-contract.md#on-disk-runtime-state) lists the
  files. This replaces, for those files, the statement under *What v1.0 freezes*
  that commit-confirm formats have no such promise. The formats themselves stay
  outside the inventory and may change. State of alpha features, config history
  and caches are not covered, and going back is not promised.

## Consequences

- "What would 1.0 take?" has one answer with an explicit decision
  table, instead of an unstated bar. The gap list is directly convertible to
  tracked work.
- The tag stays honest: it cannot happen before the evidence exists, and the
  evidence requirements are receipts of kinds the project already produces —
  except E1, which requires a first external party and is therefore not fully
  under the project's control. That dependency is explicit rather than
  hidden.
- Operators get a stated end to alpha-style breaks for the pinned surface and
  a stated 2.0 removal floor, without the project promising stability for
  EVPN, dataplane, or streaming surfaces it is still shaping.
- The existing machinery (surface checker, upgrade-exercise chain, ADR-0122
  ledger) becomes the enforcement mechanism of the 1.0 contract rather than
  a parallel system; no new tooling is required to adopt this ADR.
- Nothing here schedules the tag. Acceptance fixes the meaning and the bar;
  the timeline remains evidence-driven.

## References

- [`docs/v1-stable-contract.md`](../reference/v1-stable-contract.md) and
  [`docs/v1-stable-surface.json`](../reference/v1-stable-surface.json), the pinned
  inventory and compatibility rules
- [ADR-0122](0122-compatibility-debt-inventory.md), debt inventory, lifetime
  policies, and the recorded D2/L1 outcomes
- [ADR-0112](0112-rfc-8212-ebgp-requires-policy.md) /
  [ADR-0119](0119-rfc-8212-secure-default-config-epoch.md), RFC 8212 posture
- [ADR-0124](0124-bounded-config-history-retention.md), config-history
  formats
- [`docs/RECEIPTS.md`](../receipts.md) and
  [`docs/soaks/soak-acceptance-gates.md`](../soaks/soak-acceptance-gates.md),
  the evidence culture this bar is drawn from
- `SECURITY.md`, supported versions and reporting posture
