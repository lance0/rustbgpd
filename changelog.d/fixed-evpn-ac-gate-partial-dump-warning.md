### Fixed

- **An interrupted kernel link dump no longer causes a false warning about a
  single-active Ethernet Segment.** The daemon warned that the bound interface
  is not a bridge port when the dump had only left the port out.
