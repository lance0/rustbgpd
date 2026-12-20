### Fixed

- A dynamic neighbor's held graceful-shutdown mark and pending policy retries
  are now restored only when the current range still admits the effective
  prefix, peer group, and remote ASN that accepted it. Deleting the range and
  adding another for the same address no longer carries the old intent to the
  new neighbor.
  **Operator-visible:** a replacement dynamic range no longer advertises
  `GRACEFUL_SHUTDOWN` or repeats an old policy refresh for a neighbor that
  previously belonged to a different range.
