### Fixed

- If a peer resets before synchronization after its original Long-Lived
  Stale Time expired during replay, rustbgpd now withdraws that family's
  refreshed routes instead of retaining them for another restart period.
- A late End-of-RIB now ends long-lived retention for its family on a session
  that offers Graceful Restart without LLGR, after the stale-routes timer has
  expired. Unrefreshed routes previously stayed until the original Long-Lived
  Stale Time expired.
