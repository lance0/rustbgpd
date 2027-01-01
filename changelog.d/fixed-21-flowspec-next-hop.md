### Fixed

- RFC 9117 rechecks replacement FlowSpec rules on cover changes and no longer
  advertises a backup on a lost cover. Global and VPN FlowSpec ignore a
  nonempty hop that fits inside MP_REACH and `set next-hop` in import, explain
  and `.rpol` tests. Export still sends an empty hop (RFC 8955 erratum 7654).
- FlowSpec errors name the operator term's position. FlowSpec masks and
  `ListLeasedKeys` rule and RD tokens reject `+` in hex. `rbgp` reports bad
  snapshot hex by byte count, not value.
