### Fixed

- Deleting a neighbor with a large table no longer holds other neighbors'
  small UPDATEs back until all of its routes are withdrawn. They can now
  [pass the deleted neighbor's cleanup](../docs/reference/rib-lifecycle.md)
  between withdrawal pages, as they already could when the neighbor was
  disabled.
- A small UPDATE no longer passes the queued session-up or session-down of a
  neighbor that supplies BGP-LS routes. With optimal route reflection, a client
  could briefly be sent a path chosen by a topology that was about to go away.
