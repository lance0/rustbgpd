### Fixed

- Configuration and policy errors now name the full key path and the rejected
  value: parse errors name their table, missing fields name the table or inline
  table that requires them, duplicate keys name the key, and MRT,
  inbound-admission, and policy statement errors include their record and key.
  Neighbor and peer group errors name the record if only one holds the refused
  value. TCP-AO shape errors report the missing or invalid field instead of
  an internal enum name. See
  [configuration validation](../docs/reference/configuration.md#validation-rules).
