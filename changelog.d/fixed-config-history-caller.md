### Fixed

- `rbgp config history` shows who made a saved change of a neighbor, dynamic
  range, policy, neighbor set, policy chain, peer group or FIB table. Only
  config transactions recorded their caller; the other rows said `unknown`.
  The history format does not change, and rows that are already stored keep
  `unknown`.
