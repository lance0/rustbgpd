### Fixed

- Peer groups without members and without an explicit `gr_restart_time` now
  reject `gr_eor_grace_time > 4095`, matching the 12-bit BGP Restart Time
  ceiling and the published config JSON Schema.
- `docs/reference/rustbgpd.schema.json` now matches daemon validation for
  static neighbor `remote_asn` (`>= 1`; dynamic ranges keep `>= 0`),
  `[[ethernet_segments]]` `member_vnis` (non-empty, `1..=16_777_215`), and
  `discard_path_attributes` (forbidding reserved code `0` and protected
  attribute type codes).
