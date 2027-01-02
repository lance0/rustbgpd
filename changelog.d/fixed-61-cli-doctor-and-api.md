### Fixed

- History previews advise recovery after a failed undo; restart for a
  confirmation ID without state.
- `neighbor` shows GShut intent before discovery. Fish completes nested options.
- Doctor recognizes invalid-route rejection after loops, `prepend` or `remove`.
  Explanations correct Add-Path ranks and traces and identify
  `rfc8212_missing_export_policy` for VPN, labeled and EVPN routes.
- Neighbor, policy and export queries track unnumbered moves. MCP infers import
  family and handles absent EVPN winners. gNMI `ONCE` releases its slot on
  drain or close. Thread creation failure affects only the metrics request.
- `RUST_LOG` accepts spaces around commas. `bgp_rib_dirty_resync_total` counts
  paused replay as `still_dirty`;
  `bgp_rib_outbound_prefix_limit_actor_duration_seconds` includes partial
  recovery batches.
