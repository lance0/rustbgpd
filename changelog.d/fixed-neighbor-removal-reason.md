### Fixed

- Removing a neighbor now sends Cease / Peer De-configured (6/3) instead of
  Administrative Shutdown (6/2). With Notification Graceful Restart, the
  peer receives Hard Reset (6/9) carrying 6/3. An ordinary session rebuild
  sends Other Configuration Change (6/6) without a Hard Reset. Route
  retention, disable reasons and daemon shutdown are unchanged.
  Update alerts and peer settings that match 6/2 for a removal or rebuild,
  such as BIRD's `disable after cease` with a list of reasons.
