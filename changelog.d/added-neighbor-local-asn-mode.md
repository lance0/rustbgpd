### Added

- Per-neighbor and peer-group `local_asn_mode` (`"replace"`, `"keep-global"`,
  `"prepend-both"`) to control how `local_asn` modifies `AS_PATH` on send and
  receive (only valid together with `local_asn`; route-server clients allow
  only `"replace"`). `"keep-global"` sends `[local_asn, global.asn]` while
  storing received paths unchanged; `"prepend-both"` also prepends `local_asn`
  to stored routes and import policy while keeping the un-prepended wire path
  for first-AS, loop detection, RPKI origin, ASPA (including live ASPA table
  revalidation), pre-policy views, and BMP/MRT wire taps. Changing the mode
  resets only that neighbor, and the FRR config importer now translates plain
  `local-as <asn>` (`prepend-both`) and `local-as <asn> no-prepend`
  (`keep-global`).
