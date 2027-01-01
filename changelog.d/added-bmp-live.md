### Added

- Add, edit or remove BMP collectors by SIGHUP or config transaction,
  including the first and last collector. BGP sessions and unchanged
  collectors stay connected. Changing `sys_name` or `sys_descr` reconnects
  every collector. [Table replay and rollback](../docs/reference/configuration.md#bmp).
