### Fixed

- A dynamic neighbor disabled by repeated session crashes no longer keeps a
  second copy of its graceful-shutdown request. After `rbgp gshut --neighbor
  <addr> --clear` and `rbgp neighbor <addr> enable`, its next session started
  drained again. If its range had been removed before the last crash, the
  neighbor also stayed listed, held its slot under `dynamic_neighbor_limit` and
  could not be enabled; it is now released like a disabled one.
