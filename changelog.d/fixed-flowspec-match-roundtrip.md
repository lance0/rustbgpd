### Fixed

- `rbgp flowspec` lists numeric operators once (`port==80`, `proto>=6`) and
  keeps the separator for bitmasks (`tcp-flags=!0x0004`); listed matches
  paste back into `--match`, including a quoted range such as
  `--match "port>=1024 & <=65535"`. An IPv6 prefix with a nonzero offset
  still cannot be pasted back because the listing does not show the offset.
- JSON `components` strings change accordingly (`port===80` becomes
  `port==80`); `component_details` is unchanged.
