### Fixed

- **Unicast routes from 4-byte-ASN peers without the 4-octet AS capability**:
  eBGP sessions with a 4-byte-ASN peer that turns off capability 65 (`AS_TRANS`
  / 23456 in OPEN) no longer drop every IPv4/IPv6 unicast route at the first-AS
  check, and ASPA verifies the reconstructed path without rejecting it against 23456.
