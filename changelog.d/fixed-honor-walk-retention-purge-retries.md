### Fixed

- **Changing an honor knob no longer stalls on neighbors that don't confirm
  the removal of retained routes**: a change to `honor_graceful_shutdown` or
  `honor_blackhole` must drop routes that Graceful Restart still holds for a
  neighbor that is down. When several sessions didn't confirm that, the reload
  asked all of them again after every further neighbor. It could take minutes,
  `rbgp neighbor` could wait tens of seconds, and healthy neighbors were
  reported as failed. Each of them is now asked once per change, reads are
  answered in between, and only the neighbors that didn't confirm are
  reported. Another SIGHUP retries them, also when the neighbor rejected a
  later step of the same change; before, that reload could report success while
  the old routes were still held.
