### Fixed

- When new routes repeatedly restart an update group's initial table scan,
  the RIB now pauses incoming updates to finish a waiting policy change and
  process the session end queued behind it.
