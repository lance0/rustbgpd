### Fixed

- Setting `admin_down` in place on several neighbors no longer delays a
  reload by up to 500 ms per busy session. Each stop stays queued. If a
  stop is still waiting when the reload finishes, `rbgp config last-reload`
  lists it under `neighbors.stop`. The `disable` command still waits up to
  500 ms for the session to take the stop.
  If the reload is undone before the session takes the stop, the neighbor
  stays connected.
