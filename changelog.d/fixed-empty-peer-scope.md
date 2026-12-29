### Fixed

- An empty route list no longer counts a neighbor on another interface as a
  match if a reload moves a link-local address during the request. A selector
  for the old interface returns `NOT_FOUND`.
