### Fixed

- A static IPv6 link-local neighbor with BFD enabled no longer stops startup
  when its configured interface is missing. The daemon opens the IPv6 BFD
  socket, keeps a strict-BFD BGP session down, and starts BFD when the
  interface appears. SIGHUP and `AddNeighbor` still require the interface.
