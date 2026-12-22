### Fixed

- BGP no longer closes when a peer shuts BFD down and one of its earlier `Up`
  packets arrives after its `AdminDown`. rustbgpd treated that packet as a path
  failure in both BFD modes, and could keep BGP down until the peer ran BFD
  again.
