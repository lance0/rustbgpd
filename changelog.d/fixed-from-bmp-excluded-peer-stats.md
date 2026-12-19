### Fixed

- `rbgp diff snapshot from-bmp --neighbor` no longer refuses a capture because
  the route counts in an unselected peer's RFC 8671 statistics report do not
  match. Selected peers keep the same completeness and statistics checks.
