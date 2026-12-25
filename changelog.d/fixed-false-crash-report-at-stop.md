### Fixed

- An ordinary stop could end with a panic message. The daemon closed its
  timers while the RIB was still clearing the last sessions, so a panic report
  (`A Tokio 1.x context was found, but it is being shutdown`) could be left in
  `<runtime_state_dir>/crash/`, and `rbgp doctor` then said that the daemon had
  crashed. The stop itself was complete: sessions were closed, state was saved,
  and the exit code was 0. See
  [Known issues](../docs/reference/known-issues.md).
