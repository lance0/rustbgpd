### Fixed

- Graceful shutdown toggles and `rbgp neighbor PEER refresh-out` now
  resend large tables in pages for eligible unicast group members. Other
  peers' updates can run between pages. Recording what the member holds
  can still take one pass over the table. `refresh-out` reports acceptance
  without waiting for delivery. The background refresher waits for up to
  eight replays at once, each for at most five seconds after acceptance.
  A peer's ROUTE-REFRESH waits for the resend. If `replay-out` is refused
  during the resend, retry it afterwards. On shutdown the daemon tries to
  queue pending withdrawals, including routes that no longer fit after
  adding the shutdown community, without finishing the resend. Direct
  refreshes leave room for a new session's first table.
