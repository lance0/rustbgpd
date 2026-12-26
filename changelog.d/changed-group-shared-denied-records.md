### Changed

- An update group now keeps the unicast paths that its export policy denies
  once, in the group's table, instead of once per client. A policy that denies
  much of a large table takes far less memory per client, and a reload that
  follows it, such as undoing it, no longer waits for the clients' records.
  **Operator-visible:** `route_policy_filtered` events now report the policy
  decision at once, also for a client whose writer is full or that is due for a
  resync. An event can repeat for a path that stays denied when a client's
  policy changes again before the events of the last change are out, when the
  update group that the client left permits the path before that, or when a
  selection hold ends.
