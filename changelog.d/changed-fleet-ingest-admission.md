### Changed

- Bulk route input queued for the RIB is now bounded across all sessions,
  at 16,384 routes. When many peers send at once, for example every member
  of a route server answering the Route Refresh that an import-policy reload
  sends, the sessions beyond the bound hold their next message and TCP paces
  those peers, as for a full RIB channel. A small UPDATE (at most 16 routes)
  from a session with at most 16 routes unfinished takes no part of the
  bound, so an unrelated peer's change no longer waits for every member's
  answer to be applied first. Each session's messages keep their order. A
  message charges at most 1,536 routes against the bound, so one peer's
  oversized Extended Message never waits for the whole bound or holds it.
  **Operator-visible:** `bgp_inbound_rib_backpressure_total` gains a
  `cause` label, `channel_full` or `fleet_budget`; queries that select only
  `peer` still match. See the
  [metric reference](../docs/reference/operations.md).
