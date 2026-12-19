### Fixed

- A configuration transaction that changes a static neighbor's import
  policy now withdraws old routes still awaiting replay when a Graceful
  Restart reconnect takes over before commit. Routes announced by the
  replacement keep their original deadlines.
