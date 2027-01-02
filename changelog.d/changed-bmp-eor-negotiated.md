### Changed

- BMP post-policy Adj-RIB-In table dumps send End-of-RIB markers only for
  address families the peer negotiated, matching the pre-policy table. A peer
  that negotiated IPv4 unicast alone no longer gets IPv6 unicast or VPN
  End-of-RIB markers on `rib_in_post`. The RFC 9069 Loc-RIB view is unchanged:
  its fabricated session OPEN advertises the four streamed families, so all
  four markers remain negotiated.
