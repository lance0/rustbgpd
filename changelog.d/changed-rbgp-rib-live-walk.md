### Changed

- Human `rbgp rib`, `rbgp rib received` and `rbgp rib advertised` listings
  walk the live table, so a listing of a busy table finishes instead of
  aborting on the first change. `--json` and `--json-lines` keep the fenced
  walk, so their `complete` still means one consistent table. When a fenced
  walk stops because the table changed, the error now says so and suggests
  `--limit` or a narrower filter. A `--page-token` from one output mode does
  not continue in the other.
