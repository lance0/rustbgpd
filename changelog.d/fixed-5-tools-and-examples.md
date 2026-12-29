### Fixed

- `rs-config-render` accepts IXP Manager 7.5 and all 7.4 and 7.5 patch releases.
  It refused everything except 7.4.0. Most errors name the damaged state file
  and the repair, and `prune` refuses to run if the current generation or the
  journal is damaged.
- `rbgp config import` keeps BIRD route-server community handling, BIRD and FRR
  hold times and GoBGP's default of no graceful restart. The report lists
  `Defaults to check before cutover` (`defaults` in JSON), without a change of
  the exit code.
- `birdwatcher-adapter` counts all address families in `routes.exported`, shows
  the prefix limit of a session with one family, and writes `state_changed` in
  the format that Alice-LG reads.
- BIRD snapshots accept blank and continued community lists; a cut-off capture
  is refused. BMP and BGP snapshots check mandatory attributes, and an
  incomplete BMP capture no longer looks complete.
- **Check copied [examples](../examples/).** `ddos-mitigation` accepted every
  route and now accepts only host routes tagged `BLACKHOLE` and no FlowSpec
  rules; keep its `unicast-only.rpol` next to `config.toml`. `hosting-provider`,
  `rr-evpn-fabric` and `evpn-vtep-leaf` set `ebgp_requires_policy = true`.
  `envoy-mtls` works with `rbgp`, and `route-collector` keeps metrics on
  loopback.
- The Python controller example waits for all changes before it reports the
  replay as complete, and stops on a refused credential.
