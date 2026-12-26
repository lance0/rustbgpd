### Changed

- An update group now keeps the unicast paths that its export policy denies
  once, in the group's table, instead of once per client. A policy that denies
  much of a large table takes far less memory per client, and a reload that
  follows it, such as undoing it, no longer waits for the clients' records.
  **Operator-visible:** `route_policy_filtered` events now report the policy
  decision at once, also for a client of a group whose writer is full or that
  is due for a resync. A client without a group, such as an Add-Path client or
  one that left its group because it is slow, is still told only when its
  writer takes the update. A denial that ends within seconds may not be
  reported: with 70 clients and 400,000 routes, undoing a policy after one
  second reported about 30% of the denials. Do not count these events to count
  denials. While routes change without a pause, the events of a very large
  change can take minutes. The route event history holds 4,096 events, so one
  large denial pushes out all older ones. If every client has a policy of its
  own and policy changes follow each other before the events are out, memory can
  rise until they are: by about 12 GB for 150 clients and 400,000 denied routes
  each. An event can repeat for a path that stays denied when a client's
  policy changes again before the events of the last change are out, when the
  update group that the client left permits the path before that, or when a
  selection hold ends.
