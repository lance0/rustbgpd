### Fixed

- After a planned restart, a neighbor could keep routes that had been
  withdrawn. This happened when a reload gave it an export policy that allows
  more routes while our End-of-RIB was still going out to the neighbors, a few
  at a time, and one of those routes was withdrawn before the neighbor's turn.
  Such a neighbor now changes its policy by itself, not together with others.
