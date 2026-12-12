### Fixed

- After a restart, the EVPN daemon no longer leaves old kernel entries behind
  when Linux left them out of the first full read. It now takes over marked
  MAC, flood, neighbor and route entries in every pass until the cleanup
  deadline, not only in the first one. An entry with our marker that another
  program writes before that deadline is removed at the deadline, too, unless
  a route wants it.
- Withdrawn peer-synced MACs and flood entries no longer stay in the kernel
  when a full read left them out.
- The daemon no longer reports a remote MAC as replaced by another program
  when a full read showed only a part of its own entry.
