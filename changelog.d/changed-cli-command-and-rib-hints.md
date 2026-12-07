### Changed

- `rbgp show` and `rbgp monitor` now suggest commands for inspecting peers,
  routes, and events. Human RIB listings with more than 100,000 matching routes
  print one hint on stderr about streaming with `--json-lines` or paging with
  `--limit`.
