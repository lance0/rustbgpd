### Changed

- A client with an export policy that reads the peer (address, ASN, peer group,
  or neighbor set — both best path and `per_client_best`), conditional
  advertisements, or slow-peer isolation now gets its IPv4 and IPv6 unicast
  first table in small steps from 10,000 routes, as Add-Path and ORR clients
  do. Before, the whole table went out in one step and held the RIB actor for
  about 1.0–1.4 s at 400,000 routes; each actor slice now stays near the 25 ms
  poll budget, with lower peak memory and faster overall delivery. Clients with
  an outbound prefix limit, an ORF gate waiting for `ROUTE-REFRESH`, or a
  non-unicast `per_client_best` session still send their initial table in one
  step. See [RIB lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
