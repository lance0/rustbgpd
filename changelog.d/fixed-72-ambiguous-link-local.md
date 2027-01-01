### Fixed

- `birdwatcher-adapter` counts all exported families, shows family limits and
  `last_error` and fixes `noexport` attribution. Repeated routes update
  receipt time without losing the primary path. Duplicate link-local addresses
  across links give HTTP 502 on inventory reads; removed peers give 404 or an
  empty view.
