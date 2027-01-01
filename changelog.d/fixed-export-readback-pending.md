### Fixed

- Grouped local unicast awaiting the writer shows `PENDING`
  (`outbound_resync`), not `COMMITTED`. An identical predecessor no longer
  makes a replacement look advertised. Filtered unicast reads ignore other
  families' selection and policy waits.
- VPN explain refuses the same incomplete views as listings (dirty, closed or
  regrouped members, outstanding withdrawals). RT membership changes resume
  VPN updates despite other families awaiting End-of-RIB. `rbgp config
  last-reload` and `neighbor` show outstanding private VPN dataset changes
  even with a full writer.
- Export explain shows `exact_export_rejected` for an unencodable Add-Path
  winner even without a source selector. Local dispositions name oversized
  route-server prepends. BGP-LS and RT membership refusals count again after
  policy stops offering the route, not on retries.
