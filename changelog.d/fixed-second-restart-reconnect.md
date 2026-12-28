### Fixed

- A neighbor with Graceful Restart that restarts, connects again and loses that
  connection too before its OPEN no longer has to wait for the old session's
  hold timer. Its next connection replaces the silent one. The old session
  still ends only with a valid OPEN, and its routes stay as stale routes. See
  the [RFC notes](../docs/reference/rfc-notes.md#42--procedures-for-the-receiving-speaker).
