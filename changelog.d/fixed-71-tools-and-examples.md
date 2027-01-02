### Fixed

- `rs-config-render` accepts IXP Manager 7.4 and 7.5, escapes DEL, rejects
  invalid blackhole hops and counts distinct IRR lines. IPv6 blackhole rules
  spare IPv4 on RFC 8950 sessions. ARouteServer YAML errors hide values
  and duplicate keys.
- `prune` protects unrelated directories and rejects a generations symlink;
  rollback verifies digests; locks reject dangling symlinks. The renderer,
  daemon and doctor refuse state-file pipes.
- IXP Manager rejects candidate paths overlapping live state or containing
  `..`; recovery checks the published generation and retries failed unlocks.
  Clear the host fence when repairing a damaged journal.
- `rbgp config import` preserves BIRD communities, BIRD and FRR hold times and
  GoBGP's GR default; FRR `timers delayopen` is unsupported.
