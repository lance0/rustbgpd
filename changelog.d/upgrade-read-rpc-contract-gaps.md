### Upgrade notes

- `RibService.ListBestRoutes` now rejects requests with a non-empty
  `neighbor_address` (`INVALID_ARGUMENT`); callers that previously passed a
  neighbor address to the global best-route view must leave `neighbor_address`
  empty or call `ListReceivedRoutes`.
- `EventService.ListEvpnEvents` now bounds `limit = 0` and larger limits to a
  single page of at most 256 events and a 3 MiB encoded byte budget, returning
  a signed process-local `next_page_token` when older retained events remain.
  Upgrade `rbgp` together with `rustbgpd` (or follow `next_page_token` in
  custom clients) so `rbgp events evpn --all` walks every page instead of
  stopping after the first page.
- `ControlService.TriggerMrtDump` now enforces a 30-minute server-side
  deadline (`DEADLINE_EXCEEDED`) across queueing and dump completion,
  cancelling unfinished queued or in-flight dumps on expiry while leaving
  already-published files committed.
