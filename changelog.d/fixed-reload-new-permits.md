### Fixed

- Changing which prefixes an export filter denies no longer forces a
  second table build for a clean single-best unicast group. Up to 1,024
  prefixes can change verdict in one reload, counting new permits and
  denials together. Clients with outbound prefix limits still use the
  existing fallback paths for these changes.
