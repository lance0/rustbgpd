### Fixed

- A policy change for a neighbor whose session is busy for more than 500 ms no
  longer stops the daemon. A session can be that busy while it encodes a full
  table for its peer group, or while it runs a large UPDATE through an import
  policy with thousands of statements. The daemon could not tell whether the
  session had installed the policy, so it shut down.
  **Operator-visible:** when a session does not take a policy change in time,
  the change is withdrawn and the session keeps the policy it had. The edit or
  reload is rejected, and neighbors that had already taken it get their old
  policy back. The daemon log then says `the session was busy and did not take
  the policy`; an API policy edit itself returns only
  `policy_preflight_rejected`. Repeat the change. The daemon still stops when a
  neighbor runs a new policy and does not take the old one back. It can also
  still stop when a peer-group edit, or a reload that changes neighbors one by
  one, changes both policies of a neighbor and its session takes only the
  import policy.
  A dataset reload now asks a busy session a second time to re-evaluate its
  routes, within 2 seconds, before the reload fails.
