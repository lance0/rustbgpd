### Fixed

- A failed reload or `SetPeerGroup` no longer leaves a neighbor disabled
  solely because it exceeded a temporary inbound prefix limit. The rejection
  names each neighbor restarted after rollback. If a restart request fails,
  it reports the stopped neighbor and the command to retry.
