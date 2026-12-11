### Fixed

- VPNv6 (`AFI 2 / SAFI 128`) `MP_REACH_NLRI` decoding now rejects a 12-octet RD + IPv4 next hop as malformed (RFC 4659 §3.2.1 requires 24 or 48 octets; RFC 7606 §7.11 resets the session with NOTIFICATION 3/9), while VPNv4 (`AFI 1 / SAFI 128`) continues accepting 12-, 24-, and 48-octet next hops.
