### Fixed

- The EVPN attachment-circuit carrier monitor no longer treats a port leaving
  its bridge as a carrier loss. Such a bridge membership event could briefly
  drain an Ethernet Segment, start its recovery hold-off, withdraw its routes
  and block a single-active segment's port.
