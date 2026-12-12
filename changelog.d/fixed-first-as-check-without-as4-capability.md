### Fixed

- **First-AS check and ASPA handling for 4-byte-ASN peers without the 4-octet
  AS capability**: when a 4-byte-ASN eBGP peer turns off capability 65 (so its
  OPEN carries `AS_TRANS` / 23456), rustbgpd now runs the first-AS check
  against the two-octet `AS_PATH` as received before `AS4_PATH` reconstruction
  instead of comparing the reconstructed 4-byte leftmost ASN against 23456.
  Paths that do not start with 23456 on the wire are still treated as
  withdrawals. Because the peer's real 4-byte ASN is unknown in OPEN, ASPA
  verification now treats its neighbor ASN as unknown rather than verifying
  the reconstructed path against 23456. See
  [ASPA conformance](../docs/reference/aspa-conformance.md) and
  [Configuration](../docs/reference/configuration.md#match-conditions).
