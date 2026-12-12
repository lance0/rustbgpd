### Changed

- Inbound UPDATE processing now constructs per-family attribute sets in
  `RouteAttrBundle` lazily on first use, moves non-MP attributes out of the
  parsed UPDATE when validation retention is inactive, and defers the raw
  `MP_REACH_NLRI` rescan to the malformed-UPDATE branch.
