### Fixed

- Disabling a neighbor now drains BFD even if stopping BGP fails. Reloading
  a different BFD profile while disabling a neighbor clears its old hold.
  A timed-out BFD registration on an interface-only neighbor is retried for
  cleanup and cannot stop BGP on another interface using the same address.
