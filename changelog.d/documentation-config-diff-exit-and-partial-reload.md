### Documentation

- The settlement watchdog guide now gives the correct `rbgp config diff`
  exit codes for lost-reply recovery (1 means differences remain, 2 means
  the diff failed) and states which state a sequential known-partial
  reload leaves where: the runtime snapshot and gNMI dial-out targets take
  the partial runtime, while the config bridge, persister and per-peer
  `log_level` take the candidate file. The
  [reload matrix](../docs/reference/reload-matrix.md) now says an over-limit
  `max_prefixes_out_*` edit on the sequential route settles a known-partial
  receipt instead of abandoning the reload.
