### Fixed

- Disabling a neighbor with a busy session no longer loses the stop. When the
  session left no room in its command queue for 500 ms, `rbgp neighbor <addr>
  disable` returned an error with the neighbor marked disabled, and the session
  stayed up and was still sent routes. A reload that set `admin_down`, on the
  neighbor or on its peer group, fenced the daemon in the same case. The stop
  now stays queued and ends the session when the session takes it, and a later
  enable takes effect after it. `rbgp neighbor <addr> disable` still exits 1 in
  this case. The reload completes. If the session has still not taken the stop
  by then, `rbgp config last-reload` lists the neighbor as unapplied
  `neighbors.stop`. See [Enable / disable a
  peer](../docs/reference/operations.md#enable--disable-a-peer).
- A max-prefix breach by a session that was still closing after an explicit
  disable no longer schedules the automatic restart that enabled the neighbor
  again. If a reload set `admin_down` and is then undone, the restart is
  scheduled as before.
