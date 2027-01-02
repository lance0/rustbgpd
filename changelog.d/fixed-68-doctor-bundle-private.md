### Fixed

- `rbgp doctor` writes bundles and entries as `0600`, replaces regular files
  only on success, follows symlinks and preserves device modes. It redacts
  PEM fragments, credentials and key fields.
- Doctor flags incomplete history, paging failures and cache refusals. It
  corrects outage and max-prefix timing, probes scoped IPv6 and saves local
  evidence when an unresponsive Unix socket peer exhausts file descriptors.
  After the confirmation deadline check rollback progress rather than retrying.
