### Fixed

- Fixed Outbound Route Filtering (RFC 5291 §4) entry action codes in both
  decoding and encoding: `REMOVE` now uses `0x40` (was `0x80`), `REMOVE-ALL`
  now uses `0x80` (was `0xC0`), and the unassigned `0xC0` action value is now
  treated as malformed under RFC 5291 §6. Previously, an RFC-compliant peer
  with `prefix_orf_receive = true` that removed one entry (`0x40`) caused
  rustbgpd to reset the whole prefix filter and advertise all routes, and a
  peer sending `REMOVE-ALL` (`0x80`) was misread as a single-entry `REMOVE`.
  Released FRR versions up to 10.7.1 keep working unchanged: they only send
  `ADD` (`0x00`/`0x20`) and a one-byte `0xC0` `REMOVE-ALL` (never single-entry
  `0x80` `REMOVE`), and rustbgpd's RFC 5291 §6 reset maps `0xC0` to a
  `REMOVE-ALL` while preserving `DEFER` and `IMMEDIATE`. See
  [RFC notes](../docs/reference/rfc-notes.md#rfc-5291--rfc-5292--outbound-route-filtering-address-prefix-orf)
  and
  [Receive-side Prefix ORF](../docs/reference/configuration.md#receive-side-prefix-orf-rfc-52915292).
