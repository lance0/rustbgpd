### Fixed

- `rustbgpd --diff` now lists a peer group's `slow_peer_threshold_pct`,
  `slow_peer_duration` and `slow_peer_isolation` changes. A reload that
  changes one of them together with an in-place setting, such as a prefix
  limit, now leaves accepted dynamic members on both old values until they
  reconnect, as for every other session setting. Before, it applied the
  in-place setting alone.
- The reset count of `rustbgpd --diff` and `rbgp config diff` no longer
  includes peer-group members that keep their session: static members for which
  the edit applies in place or that override the changed field, and accepted
  dynamic members. Nor does it include a neighbor whose own edit resolves to
  the values its session already runs. `rustbgpd --diff` now computes the
  reload route from the same pinned candidate SIGHUP applies, so an edit held
  back by a pinned TCP-AO neighbor no longer makes it report the candidate as
  rejected.
- The reset count of a config transaction plan now includes every changed
  static neighbor. Before, it left out one whose edit a reload applies in
  place, such as a prefix limit, although the transaction rebuilds it.
  **Operator-visible:** existing reset counts change: SIGHUP diff counts can
  drop for sessions that stay up, and transaction plan counts can rise for
  rebuilt sessions.
