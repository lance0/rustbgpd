### Fixed

- A route too large for a client's UPDATE messages left its refusal record behind
  when the sender dropped it during an Enhanced Route Refresh. Except for a
  client with a pending resync, the counter now includes that refusal.
- A client in an update group whose resync was pending could get a withdrawal
  for a route it was never sent because the route was too large for it.
