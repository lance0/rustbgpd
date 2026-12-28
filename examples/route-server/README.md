# IXP route server

rustbgpd as an Internet-exchange route server (RFC 7947/7948): transparent
mode for every member (NEXT_HOP preserved, no AS prepend), RFC 9234 roles
with OTC, RPKI origin validation, and both path-hiding mitigations.

| File | Purpose |
|---|---|
| `config.toml` | Daemon config: two members, RPKI, policy chain |
| `hygiene.rpol` | Import hygiene in the rpol policy language, with in-language tests: reject ASPA-invalid paths, prefixes in a dated dual-stack special-purpose snapshot, and other prefixes that do not belong in the global routing table. AS_SET announcements need no term; the daemon treats them as withdrawn when it decodes the UPDATE (RFC 9774). It does not add RPKI validation state to routes as a community, because members would receive it and [draft-ietf-sidrops-avoid-rpki-state-in-bgp §6](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-avoid-rpki-state-in-bgp-12#section-6) forbids that |

## Special-purpose prefix starter

`hygiene.rpol` carries a curated starter snapshot of the IANA IPv4 and IPv6
Special-Purpose Address Registries, both updated 2025-10-09 and reviewed for
this example on 2026-07-15. It rejects the two default routes and active rows
whose `Globally Reachable` value is `False`. Active `True` or `N/A` children of
a rejected parent are accepted first. This is not a complete or live bogon
feed: terminated rows, unallocated address space, multicast, and unrelated
`True`/`N/A` rows are deliberately outside its scope.

Treat the list as deployment data. Before rollout, compare both IANA
registries with local exchange policy, update the snapshot/review dates and
the two prefix sets together, then run:

```bash
rbgp policy fmt --check hygiene.rpol
rbgp policy check hygiene.rpol
rustbgpd --check --strict config.toml
```

`reject-outside-routing-table` rejects what the registries do not cover:
prefixes shorter than /8 (IPv4) or /16 (IPv6), multicast, IPv6 outside
`2000::/3`, 6to4 more-specifics and the former 6bone. The two shortest lengths
follow OpenBGPD's
[example configuration](https://github.com/openbsd/src/blob/master/etc/examples/bgpd.conf);
[RFC 7454](https://www.rfc-editor.org/rfc/rfc7454.html#section-6.1) gives no
shortest length.

The long-prefix guard remains a separate, later chain member. If the exchange
accepts RFC 7999 BLACKHOLE more-specifics, do not add a blanket bypass: put a
narrow member/prefix-authorized exception inside that length policy, before
its generic deny, and test both the exception and an unauthorized control.

## Path-hiding (RFC 7947 §2.3), both mitigations

- If **member-alpha** offers **Add-Path receive**, it receives up to the eight
  best export-permitted candidates, subject to configured and negotiated
  Paths-Limit, and runs its own best-path selection. Check `Distribution Mode`
  in `rbgp neighbor 198.51.100.2`: `add_path` means the server negotiated
  send, `single_best` means it didn't. `Add-Path Send` shows configuration.
- **member-beta** cannot do Add-Path, so it sets **`per_client_best = true`**
  (requires `route_server_client`): when its export policy denies the best
  path, the route server advertises the best *permitted* candidate instead
  of hiding the prefix. This member can share an update group with other
  unicast members using the same selection mode and shareable policy.

## RFC 1997 `NO_EXPORT` and route-server transparency

Both members inherit the transparent default for well-known communities:
`route_server_client = true` derives `interpret_rfc1997 = false`, so routes
that a member sends with `NO_EXPORT`, `NO_EXPORT_SUBCONFED` or `NO_ADVERTISE`
pass through the server unchanged and each member enforces them at its own
edge — the arouteserver / IXP Manager convention. Set
`interpret_rfc1997 = true` on a member (or the peer-group) to have the server
itself suppress tagged routes toward that member; plain (non-RS) eBGP
neighbors get that enforcement by default.

This includes blackhole requests: a route that a member sends with `BLACKHOLE`
and `NO_ADVERTISE`, and that import policy accepts, reaches the other members.
To stop it, set `interpret_rfc1997 = true` or deny such routes in the members'
export policy.

## Try it

Check [member settings](../../docs/cookbook/route-server.md#verify) first.
A transparent route server leaves the member AS first in the path. Check
the receiving router's table as well as the server's advertised view.

```bash
# Validate the config and the rpol policy (both offline):
rustbgpd --check --strict config.toml
rbgp policy check hygiene.rpol
# Both run the `test` blocks in hygiene.rpol. To have the daemon also refuse a
# startup or SIGHUP reload whose policy fails them, set
# `[policy] require_passing_tests = true`.

# Run, then inspect a member:
rbgp neighbor 198.51.100.3                 # Distribution Mode: per_client_best
rbgp rib received 198.51.100.2
# Set PREFIX to an accepted prefix above. hygiene.rpol rejects TEST-NET.
rbgp rib --prefix "$PREFIX" advertised 198.51.100.3 --explain
```

The explain output for a per-client-best member shows the ranked candidate
ladder with per-candidate export-policy verdicts (which candidates were
denied by which policy term, and which one was advertised).

Members can be added atomically as they join:

```bash
rbgp neighbor 198.51.100.4 add --remote-asn 64503 --route-server-client \
  --per-client-best --role route_server --families ipv4_unicast,ipv6_unicast \
  --max-prefixes 50000 --max-prefix-restart-seconds 30
```

Omit inherited fields when adding through a peer group; use the matching
`--no-*` flag only to override an inherited true value.
