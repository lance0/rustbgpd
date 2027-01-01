### Fixed

- `rs-config-render` accepts IXP Manager 7.4 and 7.5 with decimal patch
  0–18446744073709551615 (no leading zeros), escapes DEL, rejects multicast
  and unspecified blackhole rewrite hops before writing and counts distinct
  IRR lines for prefix floor and receipt. IPv6 blackhole rules leave IPv4
  routes alone on RFC 8950 sessions.
- State-file refusals name files and repairs. Locks reject dangling symlinks.
  `prune` checks current and journal, refuses a generations symlink and
  removes interrupted copies, not unrelated hidden directories. Rollback
  checks the digest before switching or activating.
  `status` reports the cause of a damaged current generation once.
- The daemon, `rs-config-render` and doctor refuse named pipes in place
  of state files instead of waiting for a writer.
- `rs-config-render` hides offending values and duplicate keys in
  ARouteServer YAML parse errors.
- IXP Manager rejects candidate paths overlapping live state or containing
  `..` before writing. Recovery recognizes reformatted candidates, checks the
  published generation before picking a callback and retries failed unlocks
  after interrupted fetches.
  Recovery instructions for a damaged journal now mention removing the
  host fence too.
- `rbgp config import` preserves BIRD route-server community handling, BIRD
  and FRR hold times and GoBGP's default of no GR. FRR `timers delayopen` is
  unsupported, not a hold time. Unspecified neighbor addresses warn and exit 2.
- **Check [example](../examples/) copies** against the upgrade notes.
  `ddos-mitigation` used to accept everything; it now accepts only `BLACKHOLE`
  host routes and no FlowSpec rules. `envoy-mtls` works with `rbgp`.
