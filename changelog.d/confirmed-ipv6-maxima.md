### Fixed

- Confirmed transactions now reject a higher or removed outbound prefix limit
  even when the candidate spells the same IPv6 address differently. Otherwise
  the peer could advertise more routes than rollback permits.
