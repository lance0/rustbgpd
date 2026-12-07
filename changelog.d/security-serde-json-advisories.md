### Security

- Update `serde_json` to 1.0.157 for RUSTSEC-2026-0650, where parsing a
  `Value` from untrusted input could overflow the stack, and RUSTSEC-2026-0649,
  where deserializing a `RawValue` from a map skipped JSON validation.
