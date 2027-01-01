### Fixed

- `birdwatcher-adapter` counts all families in `routes.exported`, shows
  single-family limits and `last_error` outside Established, and separates
  `state_changed` with a space. It ignores lease countdown differences and
  spoofed reason communities. `noexport` no longer assigns another path's
  denial to the winner.
- After a peer repeats an unchanged route, `/routes/table/{table}` shows
  the latest receipt time and marks the primary path instead of returning
  HTTP 502.
- A duplicate link-local IPv6 peer address across links gives HTTP 502 for all
  inventory-dependent requests. A removed link-local peer gives 404 or an
  empty filtered view.
