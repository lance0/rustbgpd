### Fixed

- Compose examples and operator labs now copy the public test-only token to a
  daemon-owned 0600 file before starting rustbgpd, so the credential check no
  longer warns on those setups. Linux accepts the read-only systemd
  `LoadCredential=` ACL pattern (a root-owned 0440 file granting read only to
  the daemon's uid) without warning; a world-readable container secret default
  still warns but remains accepted.
  **Operator-visible:** `--check --strict` remains clean for the Compose starter
  and for systemd credentials under `DynamicUser=`. The ACL exception is exact
  and not a general ACL check; a file that fails the mode and owner rules with
  any other ACL still warns.
