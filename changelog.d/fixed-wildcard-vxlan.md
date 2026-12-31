### Fixed

- A second VXLAN port without a local address still counts toward the single-port check.
  If the only port loses its local address, pending FDB and flood removals retry when
  the address returns.
