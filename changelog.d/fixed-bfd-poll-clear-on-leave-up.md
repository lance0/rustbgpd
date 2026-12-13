### Fixed

- A BFD session now ends its Poll Sequence when it leaves Up, so later control
  packets do not keep the Poll bit set outside a sequence.
