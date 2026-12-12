### Fixed

- Large ASPA cache changes now let the RIB process updates and answer
  queries between batches. When VRP and ASPA changes overlap, the RIB
  checks both tables in the same scan before choosing each best path.
