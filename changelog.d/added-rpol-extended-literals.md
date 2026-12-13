### Added

- In `.rpol`, match, add or remove extended communities by link bandwidth
  (`LB:65000:125000000` in bytes/s), color (`COLOR:100`) or the eight wire
  octets (`0x` and 16 hex digits). `LB:` matches only non-transitive values
  and `COLOR:` matches only zero flags. Use hex for other encodings.
