### Fixed

- `next_hop_ownership = "strict_peer"` accepts a member's global IPv6 hop and
  strips its link-local companion. IPv4 MP_REACH export keeps an IPv4 hop when
  iBGP or route-server clients cannot use an IPv6 rewrite.
- An inbound reconnect can replace a connection lost during OPEN, even twice
  during GR. Negotiating zero hold at initial timeout no longer causes a 4/0
  reset 240 s later.
- In any-AS ranges, a different AS at the same address inherits neither routes
  nor counters. Disabling a member holds.
- `rbgp neighbor ADDRESS refresh-out` brackets resends for capability-70 peers
  after initial End-of-RIB, even for 10,000+ routes in one step. It skips
  families awaiting ORF or plain ROUTE-REFRESH. Resends no longer miss
  selection release but can wait for the [restart
  window](../docs/reference/configuration.md#planned-restart-window).
- `rbgp prepare-restart` uses the shortest negotiated stale time and refuses a
  full or unwritable state directory, directory in place of a marker or
  [disk](../docs/how-to/deployment.md#full-or-read-only-disk) writes over 5 s.
  Startup can report `the directory of the socket … is not writable`.
- BFD times shorter intervals from the last successful send. A delayed Final
  cannot acknowledge an unsent Poll. Removal stops `AdminDown` retries before
  five minutes (covers `DetectMult = 255` at 1 s; formerly up to 12.67 days
  with maximum `RequiredMinRx`). Failure clears stale routes even during a
  strict-BFD rebuild.
- RTC ignores trailing prefix padding. RFC 8097 states above 2 trigger a
  warning. Non-BGP-LS routes lose the BGP-LS attribute. Notification,
  malformed UPDATE and EVPN discard metrics group unknown codes under `other`;
  session events retain the original codes.
