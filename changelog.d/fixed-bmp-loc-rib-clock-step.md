### Fixed

- A new BMP collector connection with `loc_rib` now gets the whole table after
  the system clock was set back. Before, routes installed before the
  correction could be missing, and End-of-RIB followed all the same.
