### Changed

- When a large unicast source disconnects outside graceful restart, the RIB
  selects and retires its routes in pages so unrelated UPDATEs can run during
  teardown. The `source_departure_input` work histogram label measures each page.
  The RIB logs completion of each ordinary source teardown at the end of its
  actor poll.
