### Fixed

- If a peer resets before synchronization after its original Long-Lived
  Stale Time expired during replay, rustbgpd now withdraws that family's
  refreshed routes instead of retaining them for another restart period.
