### Fixed

- Relaxing an export filter no longer forces a second table build for a
  clean single-best unicast group when up to 1,024 previously denied
  prefixes become eligible. New denials and clients with outbound prefix
  limits still use the existing fallback paths.
