### Fixed

- A neighbor that vanished while the session was opening, for example after a
  power loss, can reconnect at once if it had opened the old connection itself.
  Before, if our router ID was the higher one, the daemon refused it with Cease
  6/7 until the old hold timer ended, which could take 4 minutes.
- If the daemon opened the old connection, the neighbor can replace it once our
  OPEN has had no answer for 5 seconds. If the neighbor had already sent its
  OPEN there and our router ID is the higher one, it is still refused until the
  old connection ends. See
  [known issues](../docs/reference/known-issues.md#limitations-by-design-not-bugs).
- While the daemon is dialing a neighbor, an incoming connection that never
  sends an OPEN no longer blocks the neighbor's next attempt.
