### Fixed

- A session task that crashed while a reload turned a static neighbor's
  interface into an interface-only neighbor's no longer stalls the peer
  manager. Its replacement waited for room in a full RIB mailbox when
  cleanup of an earlier interface-only neighbor on that interface was still
  deferred; the crash handler now restarts the session without that wait.
  The crash is also counted in `bgp_session_task_crashes_total` under the
  static neighbor's `peer` label, which the reload removes, instead of
  under the interface-only neighbor's.
