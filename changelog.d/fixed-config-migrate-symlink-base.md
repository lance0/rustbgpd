### Fixed

- `--migrate-config` now resolves relative `rpol_files`, `rpol_roots` and
  dataset paths from the directory of the spelled config path, the same
  lexical base boot uses, instead of the canonicalized target's directory.
  A config reached through a symlink with its policy files beside the
  symlink migrates instead of failing source validation, and a layout that
  only resolves beside the target is refused as boot refuses it. The write
  side is unchanged: the migrated file still replaces the real target and
  the symlink is preserved.
