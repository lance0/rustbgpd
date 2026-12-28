### Upgrade notes

- After a reload that changes export policy, wait until
  `rbgp config last-reload` reports `converged` before you rely on the new
  policy. A reload can now return before every client has its changes. This
  affects clients outside update groups: those with Add-Path send, an
  `orr_vantage`, conditional advertisements, or a policy that reads the
  client's address, ASN, peer group or neighbor set. From 10,000 unicast routes
  in the Loc-RIB, they get the changes in small steps (pages), one client after
  another. Until its turn, a client can keep routes that the new policy denies,
  and its ROUTE-REFRESH waits. `converged` means that the RIB has no resend
  pending, not that peers received the updates. Check the client's own table.
- A client still gets its policy change in one step if it has an outbound
  prefix maximum, waits for its ORF prefix filter, or joins or leaves an update
  group. A restart hold can have the same effect.
  `bgp_rib_paced_fallback_total{job="reload_build"}` now also counts clients
  outside update groups. See
  [policy changes](../docs/reference/rib-lifecycle.md#policy-or-config-change).
- Expect more pending clients in `rbgp config last-reload` (`pending_peers`,
  `oldest_pending_seconds`), `rbgp neighbor` (`outbound_resync_pending`,
  `outbound_dirty_seconds`), `bgp_rib_outbound_dirty_peers` and
  `bgp_rib_outbound_dirty_oldest_seconds`. Before, these could show no pending
  client while one still held denied routes. They now count a policy or dataset
  change during a first table in pages, and a dataset change while a client
  outside update groups is behind on reading. They also count a policy change
  while a restart hold covers routes that the client already has. That client
  stays pending until the hold ends, even if the new policy keeps every route.
- When a policy reload falls back to a resync, `outbound_dirty_seconds` and
  `oldest_pending_seconds` count from the start of that reload, not from the
  fallback. A finished resync no longer adds an age to a new pending incident.
- `rbgp doctor` can warn after 60 seconds although the pages still progress.
  The warning, and the HELP text of `bgp_rib_outbound_dirty_peers` and
  `bgp_rib_outbound_dirty_oldest_seconds`, now describe a paged policy or
  dataset reload and a restart hold, and no longer say resyncs retry every
  second. For an injected route, the `ListPathExportDispositions` API reports
  `outbound_resync` while a client gets its policy change in pages.
