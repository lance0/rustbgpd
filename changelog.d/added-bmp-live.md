### Added

- Add, change or remove BMP collectors (even first or last) by SIGHUP or
  transaction. Success can precede the switch: check the `bmp_switch_pending`
  gauge or `rbgp doctor`. BGP and unchanged collectors stay connected.
  Changing `sys_name` or `sys_descr` reconnects all collectors. [Replay and
  rollback](../docs/reference/configuration.md#bmp).
