### Fixed

- A client receiving its first table in pages now also gets End-of-RIB when
  routes keep changing between any two of its pages. Before, a client of a
  single-best group could hold its whole table and never get the marker while
  such changes lasted.
