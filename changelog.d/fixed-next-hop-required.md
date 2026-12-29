### Fixed

- An IPv4 announcement without NEXT_HOP from an iBGP peer over IPv4 is now
  treated as a withdrawal (RFC 4271 §5.1.3, RFC 7606 §3 (d)), as it already was
  on eBGP and over IPv6. Before, rustbgpd accepted it and used the peer's
  address as the next hop, so a replacement could send traffic to the wrong
  router.
