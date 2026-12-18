### Fixed

- Config persistence now refuses writes when the launch config symlink has been
  retargeted to a different file that the daemon has not accepted, even if that
  file is byte-identical to the accepted config.
  **Operator-visible:** API config mutations and transaction applies now return
  a stale-config refusal until SIGHUP adopts the new symlink target instead of
  overwriting the unaccepted target and invalidating subsequent external-source
  verification.
