### Upgrade notes

- Discard saved `ListRejectedRoutes` page tokens when you upgrade. The new
  daemon answers an old token with `INVALID_ARGUMENT`.
- Handle `ABORTED` with the reason `WALK_INVALIDATED` from
  `ListRejectedRoutes`: the neighbor's session was reset or replaced between
  two pages. Discard all pages and start again without a token. A neighbor
  without a session task returns `NOT_FOUND`. An idle neighbor with a session
  task can return an empty list even before its first connection.
- `ExplainAdvertisedRoute` returns `FAILED_PRECONDITION` for a VPN or
  labeled-unicast route if the neighbor negotiated Add-Path send for that
  family, and `rbgp` exits 1. List the paths with
  `rbgp rib vpn advertised PEER` or `rbgp rib labeled advertised PEER`.
- `ExplainBestPath` for one neighbor no longer adds to the policy hit counters.
  If the neighbor does not use Add-Path send, `rbgp` omits the `Adv-PathID`
  column instead of showing `(filtered)`.
- Expect the interface in link-local addresses, for example `fe80::1%eth0`:
  - `rbgp --json rib received PEER --pre-policy` includes it in each route's
    source address.
  - The text of live and backfilled events in `rbgp events watch` includes it
    for current and previous peers and for the target of a filtered route.
  - `rbgp diff advertised` includes it if you omit `--neighbor` and only one
    neighbor matches.
- Discard the text output of `rbgp rib received PEER --pre-policy` if the
  command fails. If it has already printed routes, it now warns on stderr that
  the list is incomplete. JSON is printed only after the full read.
- An empty continuation page now says that there are no further matches, not
  that there are none at all.
