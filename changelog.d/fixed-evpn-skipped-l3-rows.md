### Fixed

- Withdrawn Type 5 routes and their neighbor and router MAC entries no longer
  stay in the kernel when a full read of the kernel's tables left them out
  without saying so. The daemon now looks up each missing entry before it
  drops its record. If a lookup fails, it keeps the record and tries again. If
  a lookup cannot settle it, for example because a more specific route hides
  the prefix, the record is dropped after three reads without the entry.
- When the paths of a Type 5 route change, the daemon no longer overwrites
  another program's route that replaced ours and that a full read left out, if
  looking up the withdrawn route finds it.
- If the daemon cannot confirm at shutdown that a Type 5 route is gone, the
  route's neighbor and router MAC entries stay with it. The next start takes
  them over together.
