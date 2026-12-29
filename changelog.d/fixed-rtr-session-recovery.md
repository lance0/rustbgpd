### Fixed

- After a cache changes its session ID in a Serial Notify, the RTR client
  keeps asking for a full table across reconnects. It checks unsolicited
  responses for conflicting IDs even while a resync is due.
