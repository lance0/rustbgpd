### Fixed

- Paged received Add-Path route listings resume inside a crowded prefix by path ID
  instead of collecting and sorting every sibling path on each page. Unfiltered
  and exact-prefix filtered listings keep per-page path-index work bounded as
  the sibling count grows.
