# Exchange filter comparison

Do members of a rendered route server receive exactly the routes that the
documentation promises, also after changes? Each random exchange compares
rustbgpd, a Python reference and handwritten BIRD 2 filters. From the repository
root, with Docker, `python:3-slim` and `bird:v2.20.1-m104`
([build](../m104-arouteserver-current-rs-differential/README.md)):

```sh
cargo build --locked -p rustbgpd -p rustbgpctl -p rs-config-render --bins
tests/interop/exchange-filters/run.sh --count 10
```

This takes about a minute. `BIN` selects another binary directory, `LANE` (1–99)
the private networks `10.77.LANE.0/24` and `fd77:LANE::/64`, so runs can be
parallel. Repeat a failure with `--seed N --count 1`; `--keep-going` lists every
failing seed. Seeds alternate IPv4 and IPv6; 6 and 7 of each eight use IXP
Manager input, the others an ARouteServer context.

An exchange has 4–11 members and 3–6 changes from: registry lists, prefix limit,
RPKI data, member added or removed, session restart with and without new
filters, and new routes on a running session. ARouteServer trees are checked
with `--strict`, swapped and reloaded; IXP Manager trees go through `activate`.
After each change the best routes and every member's table must match in prefix,
AS path, next hop, origin, MED, communities and Only to Customer. An
announcement that neither the old nor the new rules permit also fails.

Some announcements use a prefix at the edge of what an exchange accepts:
shorter than /8, IPv6 outside `2000::/3`, or a special-purpose range.
`UNUSUAL` in `cases.py` lists them.

`oracle.py` follows the [renderer rules](../../../tools/rs-config-render/README.md),
the [IXP Manager profile](../../../docs/cookbook/ixp-manager-route-server.md),
IXP Manager's martian list,
the [member controls](../../../docs/cookbook/route-server.md#member-set-control-communities),
the [best-path order](../../../docs/explanation/design.md) and
[prefix limits](../../../docs/adr/0108-per-family-max-prefix-limits.md), not the
generated policy.
The rendered configurations leave `rank_by_validation` off. Both references
apply RPKI and ASPA filters without giving accepted paths a preference bonus
for their validation state.

## Feature exchanges

```sh
tests/interop/exchange-filters/run.sh --features
```

The default 33 short exchanges take about a minute. `--seed`, `--count`
and `--keep-going` work as above. Each cycle of 11 seeds changes member
ASNs and route inputs. Single-family cases alternate families by cycle.
Each exchange must also catch a negative control: compare the same observed
tables with its feature disabled in the reference.

| Seed modulo 11 | Checks |
|---|---|
| 0 | Ten competing paths, export denial before ranking, send ceiling of eight, negotiated limit of two, rank swap and withdrawal |
| 1 | Extra ASNs, prefixes and origin-bound routes, exact and longer matches, ROAs as route objects and maximum length changes |
| 2 | [Upstream ASPA](../../../docs/reference/aspa-conformance.md), including Invalid paths allowed on import but not export, changing RTR v2 data |
| 3 | IXP Manager advertise and receive actions by peer and prefix, overlapping prepends, deny and AS_IS |
| 4 | Blackhole next-hop rewrite, member opt-out and per-neighbor suppression |
| 5 | Member shutdown, `rbgp gshut` for one peer and all peers, then clear |
| 6 | IPv4 over IPv6 with and without Extended Next Hop, foreign next hop and mixed transport refusal |
| 7 | Both families in one context, two server addresses per family and two sessions of the same AS |
| 8 | Disconnected cache, changed ROAs on return, ordinary stop and [prepared restart](../../../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors) with plain GR |
| 9 | Cease at the prefix limit and timed readmission |
| 10 | Lower a limit and allow a previously rejected route together, then free capacity by withdrawal |

[Add-Path](../../../docs/reference/configuration.md) rank determines which
routes fit, not packet order. Surviving sources must keep their IDs. BIRD
sends all eligible paths in this comparison. The driver resets BIRD's
blocked import limit with an explicit inbound reload and enables its
disabled session explicitly. It expects automatic recovery from rustbgpd.

The wire check rejects routes denied by both the previous and current
rules. During [policy reload](../../../docs/reference/operations.md),
a sender's old import tags can meet a receiver's new export policy or
vice versa. The UI check allows those specific intermediate prepends,
but requires the exact new path after convergence.
