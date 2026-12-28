### Fixed

- `rs-config-render` in IXP Manager mode writes valid TOML when a member's name
  or password contains a DEL character. Before, the daemon could not read the
  generated file.
