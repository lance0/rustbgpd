# MANRS IXP Programme Action 1 on rustbgpd

> **Document class: CURRENT.**

Map rustbgpd controls to MANRS IXP Programme Action 1.

**When this is you:** Your exchange participates in or is applying to the
MANRS IXP Programme. You need to show, control by control, how a rustbgpd
route server implements Action 1 — and how members can verify each control
from the outside.

The normative source is
[MANRS-004.01, "MANRS Actions for IXP Program"](https://manrs.org/specifications/MANRS-004/01/).
Action 1 is mandatory for programme participation:

> **Action 1. Prevent propagation of incorrect routing information.
> (Mandatory)**
> The IXP implements filtering of route announcements at the Route
> Server based on routing information data (IRR and/or RPKI). Based on
> the outcome of the validation process, the invalid announcements are
> filtered in accordance with the IXP published policy.

The specification's guidance names the usual validation inputs: IRR
data (resolving the member's AS-SET), RPKI data (ROA objects or a
validated cache), and checking announcements against bogons/martians —
prefixes per RFC 1918, RFC 5735, RFC 6598, and ASNs in the AS_PATH per
RFC 5398, RFC 6793, RFC 6996, RFC 7300, RFC 7607.

This page maps each element to the config that implements it and the
surface that proves it. The TOML fragments below are excerpts and do not
load on their own. The [full example](#copyable-example) at the end is a
complete configuration that passes `rustbgpd --check --strict`.

## Requirement map

| Action 1 element | rustbgpd implementation | Verify with |
|------------------|-------------------------|-------------|
| RPKI-based filtering (validated cache) | [`[rpki]`](../reference/configuration.md#rpki) RTR client + a one-statement deny policy; `maxLength` is enforced in the Invalid determination (RFC 6811) | `rbgp policy explain` (requires `[policy.explain] enabled = true`), looking-glass filtered view |
| IRR-based filtering (AS-SET resolution) | Per-member prefix/origin sets rendered from arouteserver's resolved IRR data ([IXP filter pipeline](ixp-filter-pipeline.md)) | render receipt + looking-glass filtered view |
| Bogon / martian hygiene | Shared hygiene chain: rejection of special-purpose, too short and unroutable prefixes, ASPA-invalid reject (AS_SET announcements are treated as withdrawn at decode, RFC 9774) ([`examples/route-server/hygiene.rpol`](../../examples/route-server/hygiene.rpol)); the rendered `rs-hygiene.rpol` adds transit-free and path-length caps | `rbgp rib received <member> --rejected` |
| Filtering per published policy, fail-closed | RFC 8212 posture (`ebgp_requires_policy`), fail-stale rendering, parse-then-swap reload | `rustbgpd --check --strict`, `rbgp policy` surfaces |
| Containment of misbehaving members | Per-family max-prefix ceilings with latched teardown ([ADR-0108](../adr/0108-per-family-max-prefix-limits.md)), outbound mirrors ([ADR-0113](../adr/0113-outbound-prefix-limits.md)) | `rbgp neighbor <ip>` limit state, metrics |
| Member-visible transparency | Reject-retention store + looking-glass filtered view with reject-reason communities | Alice-LG, `rbgp rib received <member> --rejected` |

## RPKI: invalid = reject

Connect to an RTR server such as Routinator or StayRTR and deny Invalid
at import. A route
is Invalid when a covering VRP exists but the origin AS does not match
**or the announced prefix exceeds the VRP's `maxLength`** — so
maxLength violations are rejected by the same statement, per RFC 6811:

```toml
[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"

[policy.definitions.reject-rpki-invalid]
[[policy.definitions.reject-rpki-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"
```

Until the first table from the cache arrives, every route is `not_found`, so
this rule rejects nothing and an invalid route can reach other members. After
each start, check that `rbgp rpki caches` shows the cache `connected` with its
VRP counts. How to keep that time short:
[Before the first RPKI table arrives](route-server.md#before-the-first-rpki-table-arrives).

Later VRP updates re-evaluate established members whose import policy
depends on validation state, so verdicts track the cache rather than
freezing at ingress time. By default that asks each such member for an
inbound Route Refresh; `local_revalidation = true` in `[rpki]`
re-evaluates retained routes locally instead, as RFC 9324 asks. Details:
[`[rpki]` reference](../reference/configuration.md#rpki),
[ADR-0034](../adr/0034-rpki-origin-validation.md). Reject-at-import
against a live RTR cache is exercised in the M83 interop lab
([receipts.md](../receipts.md)).

## IRR filtering: the pipeline

Action 1's IRR half expects each member's announcements checked
against its registered AS-SET. rustbgpd's supported path is the
[IXP filter pipeline](ixp-filter-pipeline.md): keep your existing
arouteserver `general.yml` / `clients.yml`, dump the resolved data
model with `arouteserver template-context`, and render per-member
`.rpol` prefix/origin sets plus per-family max-prefix ceilings with
`rs-config-render`. The render is fail-stale, never fail-open: a
broken or implausibly empty IRR answer aborts the whole render and the
last good filters stay live
([ADR-0110](../adr/0110-irr-peeringdb-filtering-pipeline.md)).

Honesty note for your MANRS documentation: the daemon has no native
IRRd/bgpq4 client — IRR ingest rides arouteserver's resolver, caches,
and refresh cadence. That is the same ingest incumbent route servers
use; the rustbgpd-specific part is the render step, maintained in this
repository.

## Bogons, martians, and path hygiene

The checked-in starter hygiene chain
([`examples/route-server/hygiene.rpol`](../../examples/route-server/hygiene.rpol))
rejects ASPA-invalid paths, prefixes in a dated dual-stack special-purpose (bogon/martian)
snapshot, and other prefixes that do not belong in the global routing table:
shorter than /8 (IPv4) or /16 (IPv6), multicast, and IPv6 outside `2000::/3`.
The rendered pipeline's `rs-hygiene.rpol` adds
transit-free rejection and a path-length cap, with RPKI origin
validation folded in. Announcements carrying AS_SET segments never reach
this chain: the daemon treats them as withdrawn when it decodes the
UPDATE (RFC 9774). Wire it into
the import chain ahead of member-specific filters, as the
[route-server cookbook](route-server.md) does.

## The RFC 8212 posture

Action 1 requires that what the route server propagates is a policy
decision, not a default. With `ebgp_requires_policy = true`, an eBGP
direction that resolves no explicit operator policy runs a reserved
internal deny — deleting the filter chain makes members stop receiving
routes loudly instead of inheriting permit-all by omission:

```toml
[global]
asn = 64500
router_id = "192.0.2.1"
ebgp_requires_policy = true

# Transparent route-server export is explicit, not permit-by-omission.
[policy.definitions.rs-transparent-export]
default_action = "permit"
```

State it explicitly for a MANRS route server. With the key omitted,
enforcement stays off for configs without `config_epoch` or with
`config_epoch = 1`, and is on by default under `config_epoch = 2`
([ADR-0119](../adr/0119-rfc-8212-secure-default-config-epoch.md),
[`config_epoch`](../reference/configuration.md#config_epoch)). It is
restart-required, and `--check` names every eBGP neighbor still resolving no
explicit policy — `--strict` turns those warnings into a failing exit. See
[ADR-0112](../adr/0112-rfc-8212-ebgp-requires-policy.md) and the
[`ebgp_requires_policy` reference](../reference/configuration.md#ebgp_requires_policy--rfc-8212-explicit-policy-on-ebgp).

## Per-member prefix limits

Contain a member that de-aggregates or leaks past its registered
ceiling. These per-family limits count accepted routes. The default
`shutdown` action latches the session off on breach until explicit
re-enable (optionally with one timed restart attempt). `block` withholds
new prefixes and `warning` keeps accepting them. Both keep the session up.
The IPv6 bound below is for a dual-stack
member; the full example is IPv4-only:

```toml
[[neighbors]]
address = "192.0.2.10"
remote_asn = 64501
route_server_client = true
role = "route_server"
import_policy_chain = ["reject-rpki-invalid", "member-a-irr"]
export_policy_chain = ["rs-transparent-export"]
max_prefixes_ipv4_unicast = 10000
max_prefixes_ipv6_unicast = 2000
max_prefix_restart_seconds = 900
```

The pipeline sources these ceilings from PeeringDB via arouteserver's
resolved context. References:
[ADR-0108](../adr/0108-per-family-max-prefix-limits.md) (per-family
inbound), [ADR-0113](../adr/0113-outbound-prefix-limits.md) (outbound
mirrors), [neighbor options](../reference/configuration.md#neighbors).

## What members can verify

Action 1 filtering is only credible if members can see it working:

- **Looking glass** ([`examples/birdwatcher-adapter/`](../../examples/birdwatcher-adapter/README.md)
  + Alice-LG): accepted routes per member, and a **filtered-routes
  view** served from the daemon's reject-retention store, each
  rejection carrying machine-readable reject-reason communities
  Alice-LG renders as human-readable causes. This also satisfies the
  programme's Action 5 (provide monitoring and debugging tools — a
  route-server looking glass for members).
- **`rbgp rib received <member> --rejected`**: enumerates a member's
  rejected announcements with reasons, without needing the prefix
  known in advance.
- **`rbgp policy explain`**: replays a specific prefix through the
  import ladder and names the statement that rejected it — the
  support-ticket workflow is in [explain.md](../how-to/explain.md). The
  import direction needs `[policy.explain] enabled = true` on the daemon
  (opt-in; the MANRS example leaves it off, and without it the query
  exits nonzero with a cache-disabled error and `cache_disabled` in
  `--json`). Enable it, reload, and reset the member session
  (`rbgp neighbor <member> reset`); a reload applies `[policy.explain]`
  only to sessions started after it. `rbgp rib received <member> --rejected` needs no
  switch.

## Copyable example

The checked-in [`examples/manrs-action1/`](../../examples/manrs-action1/)
is the minimal complete example. Its
[`config.toml`](../../examples/manrs-action1/config.toml) keeps RPKI-invalid
rejection ahead of the member filter, references the `.rpol` file through
`rpol_files`, enables the RFC 8212 posture, and declares transparent export
explicitly while retaining a per-family prefix limit.

The member authorization is deliberately conjunctive. Both the resolved
AS-SET and prefix-set must match; the tail rejects everything else:

```rpol
asn-set member-a-origins { 64501 }
prefix-set member-a-prefixes { 203.0.113.0/24 }

policy member-a-irr {
    term accept-authorized {
        if route.origin-as in member-a-origins && route.prefix in member-a-prefixes { accept }
    }
    term reject-unauthorized { reject }
}
```

The adjacent in-language fixtures prove the authorized route is accepted,
the same prefix with the wrong origin is rejected, and the registered origin
cannot announce a different prefix. Validate the copy before deployment:

```bash
rustbgpd --check --strict examples/manrs-action1/config.toml
rbgp policy check examples/manrs-action1/member-a-irr.rpol
```

## Publishing your policy

MANRS asks for the filtering policy to be published (or at least
member-visible). The pieces to link from your IXP policy page: which
inputs you filter on (IRR via your arouteserver site files, RPKI
invalid = reject including maxLength, the bogon snapshot), the
max-prefix action and restart window, and where members can see their
own filtered routes (your Alice-LG instance). The
[evaluation matrix](../explanation/ixp-evaluation.md) is the capability-level
summary; this page is the per-control detail behind it.
