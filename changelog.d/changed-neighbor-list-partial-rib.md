### Changed

- Neighbor list and detail keep session rows when the RIB times out or is
  unavailable. Check [`rib_status`](../docs/reference/api.md#partial-neighbor-listing):
  missing sent counts show as `?` in the table and `null` in JSON. A list warning
  means down dynamic peers known only through retained routes may be missing.
