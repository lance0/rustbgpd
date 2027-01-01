### Fixed

- `rbgp doctor` `state_dir.writable` applies the daemon's ancestor rule to
  every existing parent of `runtime_state_dir` as well as the directory
  itself, turning red for a parent owned by another user or writable by
  another group or user without the sticky bit. When no verified local
  daemon is available to supply its group, a group-writable parent warns
  instead of turning red.
