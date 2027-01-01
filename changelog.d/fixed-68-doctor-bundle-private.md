### Fixed

- `rbgp doctor` stores bundles and entries as `0600` even in shared temporary
  directories. It replaces regular `--output` files on success only; open
  handles retain old contents. It follows symlinks, narrowing regular targets
  to `0600` but keeping device modes.
- Bundle text hides PEM private keys (even tails starting mid-key),
  `authorization`, `private key`, `private-key` and `private_key` fields, and
  lines with `passphrase`, `api_key`, `apikey` or `key_hex`.
- Doctor times outages from the first attempt, marks backward times unknown,
  reports paging failures and preserves redacted errors' gRPC codes. It skips
  pipes during config discovery. If a daemon on a Unix socket has no free file
  descriptors and does not answer, doctor saves local evidence without
  waiting for each RPC.
- Doctor no longer dates a new max-prefix hold from a loss before the
  neighbor came back up.
- Doctor probes scoped IPv6 and uses the IPv6 port for `listen_port = 0`.
  After a successful bind, check firewall and kernel limits. It flags
  incomplete session history, names caches with record refusals since startup
  and identifies affected Ethernet Segment interfaces.
- `state_dir.writable` checks all existing parents, for foreign owners or
  unsafe shared writes without sticky protection. Unknown daemon group gives a
  warning for group writes. For `ownership_ambiguous`, doctor supplies
  `--runtime-state-dir DIR` to `rustbgpd --release-core-isolation` or asks for
  the instance directory.
- `doctor --pre-upgrade` fails on malformed
  `bgp_runtime_config_settlement_active` samples. After the confirmation
  deadline check rollback progress rather than retrying.
