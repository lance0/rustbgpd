### Fixed

- `rs-config-render` accepts IXP Manager 7.4 and 7.5, escapes DEL, rejects
  invalid blackhole hops and counts distinct IRR lines. IPv6 blackhole rules
  spare IPv4 on RFC 8950 sessions. ARouteServer YAML errors hide values and
  duplicate keys.
- `prune` protects unrelated directories and rejects a generations symlink.
  Rollback verifies digests. Locks reject dangling symlinks. The renderer,
  daemon and doctor refuse state-file pipes.
- IXP Manager rejects candidate paths overlapping live state or containing
  `..`. Recovery checks the published generation, recognizes reformatted
  candidates and retries failed unlocks. Clear the host fence when repairing a
  damaged journal.
- `rbgp config import` preserves BIRD communities, BIRD and FRR hold times and
  GoBGP's GR default. FRR `timers delayopen` is unsupported. Unspecified
  neighbor addresses exit 2.
- **Check [example](../examples/) copies** against the upgrade notes.
  `ddos-mitigation` accepts only `BLACKHOLE` host routes and no FlowSpec.
  `envoy-mtls` works with `rbgp`.
