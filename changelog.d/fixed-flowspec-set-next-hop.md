### Fixed

- `FlowSpec` routes (`ipv4-flowspec`, `ipv6-flowspec`, `vpnv4-flowspec`,
  `vpnv6-flowspec`) now ignore every `set next-hop` action across policy
  evaluation, statement explain, `.rpol` tests, and import storage. Previously
  an IPv4 `set next-hop` on import inserted a legacy `NEXT_HOP` attribute into
  the stored `FlowSpec` route and appeared in explain output (wire export
  already stripped `NEXT_HOP` and kept next-hop length 0).
