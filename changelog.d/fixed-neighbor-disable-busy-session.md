### Fixed

- Disabling a neighbor with a busy session no longer loses the stop. When the
  session left no room in its command queue for 500 ms, `rbgp neighbor <addr>
  disable` returned an error with the neighbor marked disabled, and the session
  stayed up and was still sent routes. A reload that set `admin_down`, on the
  neighbor or on its peer group, failed on the first busy session and left the
  daemon fenced. The stop now stays queued and ends the session when the session
  takes it, and a later enable takes effect after it. `rbgp neighbor <addr>
  disable` still waits up to 500 ms and exits 1 in this case, but says that the
  neighbor is disabled. The reload completes without waiting for each session,
  with every stop queued. If a stop is still waiting when the reload has made
  its peer changes, `rbgp config last-reload` lists the neighbor as unapplied
  `neighbors.stop`. If the reload is undone before the session takes the stop,
  the neighbor stays connected, unless BFD or its link has gone down. A rejected
  reload that had enabled a neighbor lists it the same way when the stop that
  disables it again is still waiting. See [Enable / disable a
  peer](../docs/reference/operations.md#enable--disable-a-peer).
- A max-prefix breach by a session that was still closing after an explicit
  disable no longer schedules the automatic restart that enabled the neighbor
  again. If a reload set `admin_down` and is then undone, the restart is
  scheduled as before.
