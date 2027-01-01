### Fixed

- An unusable `NEXT_HOP` address, such as `0.0.0.0`, no longer matters in an
  UPDATE that announces no classic IPv4 routes. Before, rustbgpd withdrew the
  IPv6, VPN, EVPN or other `MP_REACH_NLRI` routes of that UPDATE, and reset the
  session if the UPDATE only withdrew routes. The address is now ignored, as
  [RFC 4760 section 3](../docs/reference/rfc-notes.md#3--mp_reach_nlri-type-14)
  recommends.
