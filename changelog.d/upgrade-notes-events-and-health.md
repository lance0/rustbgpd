### Upgrade notes

- `GetHealth.total_routes` and `rbgp health` now count the best routes of all
  families, not only unicast. For the previous total, use
  `sum by (instance) (bgp_rib_loc_prefixes{family=~"ipv4_unicast|ipv6_unicast"})`.
- Look for a send-hold expiry (code 8, subcode 0) in the reason of the
  `SESSION_LOST` event, not among sent NOTIFICATIONs.
- Expect lower counts of sent NOTIFICATIONs. Sent events, `notifications_sent`,
  `bgp_notifications_sent_total` and the NOTIFICATION part of
  `bgp_messages_sent_total` now cover only messages that were queued on the
  connection. That does not prove delivery.
- An empty `old_state` in `SESSION_STATE_CHANGED` marks a promotion snapshot,
  not another transition. `new_state` is the new primary's current state.
  This can happen on the first inbound connection, not just when replacing
  an established session. gNMI `ON_CHANGE` ignores a candidate until promotion.
- `SESSION_LOST` now also appears when an established neighbor is replaced or
  removed, when a disabled dynamic neighbor is released, when a session crashes
  or does not stop in time, and when a failed TCP-AO key change or a route-flap
  dampening capacity block aborts it. Before, `bgp_session_flaps_total` could
  increase without a loss event. The reason says `session task crashed` or
  `session task aborted before it reported its end`, but not what caused the
  abort. A delayed
  `SESSION_ESTABLISHED` can appear just before the loss.
- Session events for link-local neighbors keep the interface.
- In BFD and per-route FIB watches, `event bridge lagged` means that the daemon
  lost events before they reached any watcher. `event stream lagged` means that
  your client was too slow. A full buffer no longer drops the first warning.
  `missed_count` includes events that your filter would have excluded.
- `PolicyEvent.affected_peer_count` now counts the neighbors that one edit
  affected. Zero means none. A reload used to repeat one total for every
  changed object. Do not add the counts up: a neighbor can use several objects.
- For a reload with route `generation` in `rbgp config last-reload`, the count
  for a policy or neighbor set includes neighbors that used it before the
  reload, even removed ones. For route `sequential`, it covers the neighbors
  that each step updated.
