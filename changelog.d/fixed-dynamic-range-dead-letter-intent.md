### Fixed

- A dynamic neighbor's held graceful-shutdown mark and pending policy retries
  are now restored only when the range accepting the next connection matches
  the stored effective prefix, peer group, and configured ASN. Deleting the
  range and adding another for the same address, adding a more-specific range,
  or moving the prefix to another peer group no longer carries the old intent
  to the new neighbor.
  **Operator-visible:** a replacement dynamic range no longer advertises
  `GRACEFUL_SHUTDOWN` or repeats an old policy refresh for a neighbor that
  previously belonged to a different range.
