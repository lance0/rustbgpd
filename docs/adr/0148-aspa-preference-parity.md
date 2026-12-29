# ADR-0148: Equal preference for ASPA Valid and Unknown

**Status:** Accepted (supersedes part of ADR-0123; the step is opt-in since [ADR-0149](0149-opt-in-validation-ranking.md))
**Date:** 2026-12-21

## Context

ASPA verification applies at eBGP ingress, not on iBGP sessions
([draft-34 §6.2](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-34#section-6.2)).
An iBGP route therefore carries Unknown even when the border router that
learned it verified the path. A locally originated route also carries
Unknown. Ranking Valid above Unknown let a border router prefer its own
Valid backup link over an iBGP path with higher LOCAL_PREF.

[Section 5.7](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-34#section-5.7)
recommends equal preference for Valid and Unknown. It also recommends
excluding Invalid routes and requires keeping them for re-evaluation.
Equal preference alone excludes no routes and needs no new retention.

## Decision

Supersede only the requirement in [ADR-0123](0123-aspa-v27-mitigation-and-retention.md)
to activate equal preference and Invalid ineligibility together. At step
0.7, after RPKI and before LOCAL_PREF, prefer Valid and Unknown equally
above Invalid. Use the same rule for multipath. Keep the verdicts distinct
for policy and diagnostics.

Invalid remains eligible unless policy denies it. The lossless retention
conditions in ADR-0123 still apply to default exclusion. This implements
only part of [§5.7](../reference/aspa-conformance.md).

## Consequences

Later steps can change the winning exit and exported path, including
between two eBGP paths. Otherwise equal paths can now share an ECMP group.
During a rolling upgrade, routers running different versions may choose
different exits.

The Invalid penalty remains local. A path selected as Invalid on another
router arrives over iBGP as Unknown and can beat a locally verified
Invalid path even if the latter has higher LOCAL_PREF.
