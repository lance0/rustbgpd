### Fixed

- If the daemon stops before you confirm an apply, the next start renames the
  unconfirmed config to `<config>.unconfirmed-<16 hex digits>` and restores the
  earlier one. A power loss during the rename can no longer lose the
  unconfirmed config.
- A daemon killed during a confirmed apply could leave
  `commit-confirm-v3-prior.toml` in the runtime state directory. If a policy or
  dataset file that it names was then gone, every later confirmed apply was
  refused. The daemon now removes this leftover itself.
- A power loss during `rbgp config plan` or `rbgp config apply` can no longer
  leave a temporary copy of the config, with its secrets, in the runtime state
  directory. If the storage cannot sync in time, the command now fails and
  changes nothing.
