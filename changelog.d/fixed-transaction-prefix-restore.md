### Fixed

- Rolling back a configuration transaction no longer leaves a neighbor
  disabled solely because it exceeded a trial prefix limit. If the reported
  count fits the restored settings, rustbgpd requests one restart after a
  failed save, a commit-confirm abort or a timeout. Dynamic neighbors must
  reconnect. An operator enable or disable during the trial takes precedence.
