### Fixed

- `rbgp diff advertised` checks the ASN, negotiated families and advertised
  routes of the same neighbor. If several neighbors share a link-local
  address, use `--neighbor fe80::2%swp1` to select one. An ambiguous address
  now exits 2 and lists the matching peers.
