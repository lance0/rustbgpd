### Fixed

- Export-policy reloads that affect one group of clients but cannot be applied
  directly could build the new table twice, and next-hop-only policy changes
  could build it three times. When that group's batch falls back before
  commit, the prepared table is now passed to the fallback and committed once
  instead of rebuilt. Other cases that need the slower rebuild still discard
  and rebuild the table, and a client arriving between preparation and commit
  can still take or displace it, so a second build remains possible.
