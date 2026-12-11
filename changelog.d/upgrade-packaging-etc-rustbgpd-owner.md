### Upgrade notes

- Native `.rpm` and `.deb` packages now ship `/etc/rustbgpd` as
  `0750 rustbgpd:rustbgpd` (owned by the service user, with no group or other
  write) so runtime config-mutating RPCs and commit-confirmed v3 journal
  transactions work out of the box. On upgrade from earlier releases where
  `/etc/rustbgpd` was `0750 root:rustbgpd`, RPM updates the directory ownership
  directly and the `.deb` `postinstall` script reconciles it to
  `0750 rustbgpd:rustbgpd` (unless a `dpkg-statoverride` entry is set for
  `/etc/rustbgpd`). `/etc/rustbgpd/config.toml` remains `0640 root:rustbgpd`
  (`config|noreplace`) on install/upgrade until a daemon-persisted mutation
  atomically replaces it with a `0600 rustbgpd:rustbgpd` file. SIGHUP-only
  deployments that want `/etc/rustbgpd` kept read-only to the daemon should add
  a systemd drop-in with `ReadOnlyPaths=/etc/rustbgpd`.
