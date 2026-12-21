### Fixed

- The link monitor no longer keeps outdated interface state after a burst of
  interface or address changes overruns its netlink socket. A change queued
  before the overrun could overwrite the newer state read afterwards, and
  stayed until the next change on that interface. A strict BFD neighbor on a
  renamed link could then be held down, and fast external failover could act
  on a link state that no longer applied.
