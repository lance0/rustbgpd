### Fixed

- Close four read/control gRPC contract gaps: `RibService.ListBestRoutes` now
  rejects a non-empty `neighbor_address` with `INVALID_ARGUMENT` instead of
  silently returning global best routes; `EventService.ListEvpnEvents` bounds
  `limit = 0` and larger limits to 256 events and a 3 MiB encoded byte budget
  per page (always returning at least one event) with additive signed,
  process-local `page_token` / `next_page_token` paging (`rbgp events evpn
  --all` pages to completion in chronological order so wide route-target lists
  stay below the 4 MiB gRPC message limit); `docs/reference/api.md` and
  `proto/rustbgpd.proto` document that `EventService.WatchEvents` rejects
  non-unicast `afi_safi` values (EVPN, BGP-LS, FlowSpec) with
  `INVALID_ARGUMENT`; and `ControlService.TriggerMrtDump` enforces a 30-minute
  server-side deadline (`DEADLINE_EXCEEDED`) that cancels unfinished queued or
  in-flight dumps while leaving already-published files committed.
