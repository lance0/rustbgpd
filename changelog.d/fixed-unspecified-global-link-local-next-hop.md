### Fixed

- An interface-bound IPv6 link-local session now accepts the 32-byte
  `[::, fe80::x]` next hop that BIRD sends by default when no global address
  exists, for IPv6 unicast and for IPv4 unicast over Extended Next Hop,
  without the Link-Local Next Hop capability (BIRD does not implement it).
  Such routes used to be treated as withdrawn and counted as malformed while
  the session stayed up. The route is imported with the link-local next hop
  on the session's interface, and `::` is never exported. A bare `::`, `::`
  with a non-link-local second address, and the same form on a global
  session are still treated as withdrawn. See the
  [RFC 4760 notes](../docs/reference/rfc-notes.md#rfc-4760--multiprotocol-extensions-for-bgp-4).
