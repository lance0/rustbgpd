### Fixed

- Session history and live events now report `SESSION_LOST` when the task of an
  established session crashes, does not stop in time, or is aborted by a
  route-flap-dampening capacity block or a failed TCP-AO key change. The
  reason names the crash or the abort. Previously `bgp_session_flaps_total`
  increased without a loss event, and the history showed two establishments
  in a row.
