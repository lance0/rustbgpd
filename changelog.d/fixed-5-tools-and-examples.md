### Fixed

- `rs-config-render` accepts IXP Manager 7.4 and 7.5 with or without a
  decimal patch number (0–18446744073709551615, no leading zeros).
  It escapes DEL in TOML. Most state errors name files and repairs.
  `prune` checks the current generation and journal. Locks refuse dangling
  symlinks.
- `rbgp config import` keeps BIRD route-server community handling, BIRD
  and FRR hold times and GoBGP's default of no graceful restart.
  `Defaults to check before cutover` (`defaults` in JSON) does not change
  the exit code.
- `birdwatcher-adapter` counts all families in `routes.exported`, shows
  single-family prefix limits and `last_error` for peers not Established,
  and uses space-separated `state_changed` timestamps. It strips received
  communities that mimic its own reasons.
- BIRD snapshots accept blank and continued community lists, not truncated
  captures. BGP and BMP snapshots check mandatory attributes. Incomplete
  BMP captures or peers without unicast fail (exit 2). For a lone
  link-local next hop, check both OPENs for Link-Local Next Hop and, for
  IPv4 over IPv6, Extended Next Hop for IPv4 unicast. Unrelated or malformed
  capabilities do not count.
- **Check copied [examples](../examples/).** `ddos-mitigation` accepted every
  route and now accepts only host routes tagged `BLACKHOLE` and no FlowSpec
  rules; keep its `unicast-only.rpol` next to `config.toml`. `hosting-provider`,
  `rr-evpn-fabric` and `evpn-vtep-leaf` set `ebgp_requires_policy = true`.
  `envoy-mtls` works with `rbgp`, and `route-collector` keeps metrics on
  loopback.
- The Python controller checks integer path IDs and origins and array
  paths and communities. It waits for replay to finish and stops on a
  refused credential.
