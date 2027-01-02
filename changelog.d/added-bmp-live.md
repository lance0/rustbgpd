### Added

- SIGHUP or a transaction can change [BMP collectors](../docs/reference/configuration.md#bmp),
  even the first or last. Check `bmp_switch_pending` or `rbgp doctor` for
  completion. Changing `sys_name` or `sys_descr` reconnects all collectors.
