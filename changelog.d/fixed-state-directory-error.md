### Fixed

- A `runtime_state_dir` that is a file, or that the daemon may not read, is
  now reported as that at startup, with the directory and the user it must
  belong to. The daemon claimed to have found a pending confirmed change of
  v0.64.0 and advised to start that version.
