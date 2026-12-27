# Exchange filter comparison

Do members of a rendered route server receive exactly the routes that the
documentation promises, also after changes? Each random exchange compares
rustbgpd, a Python reference and handwritten BIRD 2 filters. From the repository
root, with Docker, `python:3-slim` and `bird:v2.19.3-m104`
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

`oracle.py` follows the [renderer rules](../../../tools/rs-config-render/README.md),
the [IXP Manager profile](../../../docs/cookbook/ixp-manager-route-server.md),
the [member controls](../../../docs/cookbook/route-server.md#member-set-control-communities),
the [best-path order](../../../docs/explanation/design.md) and
[prefix limits](../../../docs/adr/0108-per-family-max-prefix-limits.md), not the
generated policy.

Not covered: Add-Path, white lists, ROAs as route objects, ASPA, UI filters,
blackhole next-hop rewrite, graceful shutdown, RFC 8950 and both families in
one ARouteServer context.
