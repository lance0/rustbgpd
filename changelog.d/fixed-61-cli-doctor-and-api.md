### Fixed

- `rbgp` reports refused certificates and missing HTTP/2 as TLS errors (exit
  1). HTTPS tries another family after 300 ms. TLS checks omit IPv6 zones.
  gRPC and gNMI accept mixed-case `Bearer`.
- History previews give recovery advice after a failed undo. Restart for a
  confirmation ID without state. `config status` sends pending commands to
  stderr.
- Fish completes nested options. `neighbor --wide` aligns wide text and
  rejects actions. Out-of-range EVPN and BGP-LS types exit 64. Withdrawals omit
  empty `from`.
- `rbgp diff advertised` skips eBGP LOCAL_PREF and needs `GetGlobal`.
  `neighbor` shows GShut intent before discovery. `policy get` includes path
  length, LOCAL_PREF and MED bounds.
- Doctor recognizes invalid-route rejection after loops, `prepend` or
  `remove`. Explanations correct Add-Path ranks and traces and identify
  `rfc8212_missing_export_policy` for VPN, labeled and EVPN routes.
- Neighbor, policy and export queries track unnumbered moves. MCP infers
  import family and handles absent EVPN winners. gNMI `ONCE` releases its slot
  on drain or close.
- `RUST_LOG` accepts spaces around commas. Thread creation failure affects
  only the metrics request. `bgp_rib_dirty_resync_total` counts paused replay
  as `still_dirty`; `bgp_rib_outbound_prefix_limit_actor_duration_seconds`
  includes partial recovery batches.
