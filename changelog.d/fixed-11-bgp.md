### Fixed

- `next_hop_ownership = "strict_peer"` accepts a member's global IPv6 hop and
  strips its link-local companion. IPv4 MP_REACH keeps an IPv4 hop when
  iBGP or route-server clients cannot use an IPv6 rewrite.
- Inbound reconnects replace connections lost during OPEN; zero hold at initial
  timeout no longer sends a 4/0 reset. In any-AS ranges, a new AS at the same
  address inherits neither routes nor counters; disabling a member holds.
- `rbgp neighbor ADDRESS refresh-out` brackets capability-70 resends after
  End-of-RIB and skips families awaiting ORF or plain ROUTE-REFRESH; resends no
  longer miss selection release but can wait for the [restart
  window](../docs/reference/configuration.md#planned-restart-window).
- `rbgp prepare-restart` uses the shortest negotiated stale time and refuses a
  full or unwritable state directory, a directory in place of a marker or
  [disk writes](../docs/how-to/deployment.md#full-or-read-only-disk) over 5 s.
- BFD times shorter intervals from the last successful send; a delayed Final
  cannot acknowledge an unsent Poll. Removal stops `AdminDown` retries before
  five minutes. Failure clears stale routes even during a strict-BFD rebuild.
- RTC ignores trailing prefix padding. RFC 8097 states above 2 trigger a warning.
  Unknown notification, malformed UPDATE and EVPN discard codes group under
  `other`; session events keep original codes.
