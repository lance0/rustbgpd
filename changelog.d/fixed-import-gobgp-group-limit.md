### Fixed

- `rbgp config import` now warns when a GoBGP neighbor replaces a peer
  group's address family without repeating its prefix limit. The imported
  neighbor inherits that limit and can shut down when it exceeds the count.
