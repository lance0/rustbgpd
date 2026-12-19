### Fixed

- `rbgp diff snapshot from-bmp --neighbor` no longer refuses a capture because
  an unselected peer's RFC 8671 statistics report differs after that session
  closes. Selected peers keep the same completeness and statistics checks.
