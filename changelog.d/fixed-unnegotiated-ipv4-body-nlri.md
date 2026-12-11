### Fixed

- Ignored classic IPv4 body NLRI announcements, body withdrawals, and
  empty-UPDATE End-of-RIB markers on sessions that did not negotiate IPv4
  unicast (such as IPv6-only or `disable_ipv4_unicast = true` sessions),
  emitting a bounded inbound warning without resetting the session and still
  resetting the hold timer on ignored empty UPDATEs.
