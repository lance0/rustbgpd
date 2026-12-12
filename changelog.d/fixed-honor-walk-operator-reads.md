### Fixed

- **Operator reads are no longer blocked across runs of unresponsive sessions
  during honor-knob reloads**: when changing `honor_graceful_shutdown` or
  `honor_blackhole` encounters a neighbor whose session does not answer,
  rustbgpd now answers one waiting operator read (such as listing neighbors)
  after recording that neighbor's failure, instead of holding every read until
  the entire walk finishes. A neighbor reports the policy its session last
  acknowledged, and queued mutations still wait for the walk to complete.
