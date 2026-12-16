### Fixed

- During a large export-policy reload, the RIB can process route updates
  between batches of temporary results it frees after preparing a new
  export table. Previously, updates waited for the entire cleanup.
