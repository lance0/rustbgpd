### Fixed

- Paged received Add-Path route listings resume inside a crowded prefix by path ID
  instead of collecting and sorting every sibling path on each page, bounding
  per-page path-index work as the sibling count grows.
