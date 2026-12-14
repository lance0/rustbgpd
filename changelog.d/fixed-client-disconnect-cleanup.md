### Fixed

- On most disconnects, including entry into graceful restart, independent
  unicast updates can run while the daemon frees the client's OTC records,
  export rejections and, for the last member of a single-best unicast group, its
  shared table. Reconnects, other departures, reloads and regrouping wait for
  cleanup to finish.
