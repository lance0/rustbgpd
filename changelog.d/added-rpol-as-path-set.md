### Added

- In `.rpol`, declare a reusable `as-path-set NAME { "regex", ... }` and
  match it with `route.as-path in NAME`. Members use the same
  Cisco/Quagga-style regex dialect as `route.as-path matches`, including
  `_` boundary anchors, and a distinct set compiles to one shared indexed
  matcher; explain names the first matching member in canonical order.
  An empty set matches nothing; inline `matches` is unchanged.
