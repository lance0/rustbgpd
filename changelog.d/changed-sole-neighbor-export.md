### Changed

- With one neighbor and no dynamic range at session setup, `rbgp neighbor
  ADDRESS` shows `Update Group: sole_neighbor`. Direct export keeps routes
  unchanged and saves a shared table, even if you add peers later. At
  1,010,730 routes peak memory fell from 1,470 to 672 MiB and barely rose on
  policy reload.
