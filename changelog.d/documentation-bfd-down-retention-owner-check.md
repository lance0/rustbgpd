### Documentation

- The stale-route retention guide in `operations.md` now lists every
  path that delivers a strict peer's BFD Down while BGP is pre-OPEN —
  a BFD failure, an unacknowledged BFD reload, a link-local BFD scope
  move, and a peer newly made strict while BFD is not Up — and states
  that the resulting retention withdrawal is owner-checked: if a newer
  session has taken over the retention, the end is discarded and the
  newer session's rows stay.
