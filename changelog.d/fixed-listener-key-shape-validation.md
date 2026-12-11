### Fixed

- Refuse dynamic neighbor ranges and neighbor addresses whose authentication
  a plaintext or MD5 listener cannot honor. IPv4-mapped IPv6 neighbor
  addresses and `[[dynamic_neighbors]]` prefixes are rejected (`IPv4-mapped
  IPv6 prefix "::ffff:192.0.2.0/120" is not usable; use the IPv4 form
  192.0.2.0/24`), a host-length range equal to a static neighbor's address is
  rejected because its kernel key would shadow the neighbor, and an MD5 or
  TCP-AO range that intersects `fe80::/10` is rejected when an interface-only
  neighbor exists, since that neighbor's unsigned inbound SYNs would be
  dropped without a log.
