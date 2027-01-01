### Fixed

- `rbgp doctor` writes bundles and entries as `0600`. It replaces regular
  files only on success, follows symlinks and preserves device modes. Bundles
  redact PEM fragments, credentials and key fields.
- Doctor flags incomplete history, paging failures and cache refusals. It
  corrects outage and max-prefix timing, probes scoped IPv6, skips pipes and
  saves local evidence when an unresponsive Unix socket peer exhausts file
  descriptors.
- `state_dir.writable` checks parent ownership and shared writes. For
  `ownership_ambiguous`, doctor gives the instance state directory or asks for
  it.
- Malformed `bgp_runtime_config_settlement_active` samples fail `doctor
  --pre-upgrade`. After the confirmation deadline check rollback progress
  rather than retrying.
