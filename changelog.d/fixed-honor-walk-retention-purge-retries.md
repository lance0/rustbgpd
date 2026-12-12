### Fixed

- **Honor-knob reloads no longer retry unconfirmed retained-route purges after
  every neighbor**: changing `honor_graceful_shutdown` or `honor_blackhole`
  now attempts each pending or previously unconfirmed retained-route purge once
  at the end of the walk instead of repeating every unconfirmed purge after
  each updated neighbor, and answers waiting operator reads between completed
  purges. Previously, silent sessions multiplied purge timeouts across the walk
  and held operator reads for tens of seconds.
