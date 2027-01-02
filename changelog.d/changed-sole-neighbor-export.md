### Changed

- One neighbor and no dynamic range at session setup: `rbgp neighbor ADDRESS`
  shows `Update Group: sole_neighbor`. Skipping the shared export table
  halved peak memory in the one-feed run. Routes stay the same; adding
  peers later leaves this session ungrouped.
