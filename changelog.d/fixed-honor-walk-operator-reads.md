### Fixed

- **Operator reads are no longer blocked across runs of unresponsive sessions
  during honor-knob reloads**: when changing `honor_graceful_shutdown` or
  `honor_blackhole` encounters a neighbor whose session does not answer,
  rustbgpd now serves queued operator reads (such as listing neighbors) after
  recording that neighbor's failure instead of waiting for the entire walk to
  finish. Failed neighbors continue to report their prior settled policy, and
  queued mutations still wait for the walk to complete.
