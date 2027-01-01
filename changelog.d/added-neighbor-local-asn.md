### Added

- Per-neighbor and peer-group `local_asn` for eBGP sessions (including dynamic
  neighbors via their peer group and route-server clients). Uses replace
  semantics (matching BIRD `local ... as X` and FRR `local-as X no-prepend
  replace-as`): OPEN, outbound `AS_PATH` prepend, RFC 9234 OTC,
  `remove_private_as = "replace"`, BMP Peer Up, gNMI `Get`/`Subscribe`
  `local-as`, and `rbgp neighbor`/`peer-group` output reflect the session's
  `local_asn`, while inbound `AS_PATH` is stored unchanged and loop detection
  checks both `local_asn` and `[global].asn`.
