### Upgrade notes

- Named TOML policies under `[policy.definitions]` can no longer contain
  `(` or `)` in their names, which are reserved for parameterized `.rpol`
  policy calls. Configurations or API clients that define such names must
  rename those policies and update any chain references before upgrading.
  Finish any pending confirmed transaction before the upgrade; `--check`
  does not read its saved configuration.
