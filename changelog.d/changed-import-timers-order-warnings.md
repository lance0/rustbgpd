### Changed

- `rbgp config import` now warns (exit 2) when a BIRD keepalive setting
  combined with a template or protocol hold time differs from `hold_time/3`,
  when an FRR neighbor sets its own remote AS or activates a family that
  conflicts with a peer-group join, and names the source lines and
  template/peer group of conflicting max-prefix actions. Limit actions and
  conflict warnings consider only active address families, and unused BIRD
  templates with differing family limit actions no longer fail the import.
  The route-server migration guide notes the BIRD/FRR default hold times
  compared with rustbgpd's 90 seconds.
