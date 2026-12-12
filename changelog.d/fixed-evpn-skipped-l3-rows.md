### Fixed

- Withdrawn Type 5 routes and their neighbor and router MAC entries no longer
  stay in the kernel when a full read of the kernel's tables left them out
  without saying so. The daemon now looks up each missing entry before it
  drops its record. If a lookup fails, it keeps the record and tries again. If
  a lookup cannot settle it, for example because a more specific route hides
  the prefix, the record is dropped after three reads without the entry.
