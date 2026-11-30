### Changed

- During a paced unicast source departure, the RIB classifies each queued route
  batch once instead of re-inspecting its keys for every conflict page, which
  reduces departure work while many UPDATEs are waiting.
