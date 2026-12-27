### Fixed

- `rbgp config import` now flags a BIRD `keepalive time` when neither
  the protocol nor its templates set a hold time. Review `hold_time`
  before cutover: rustbgpd derives the keepalive interval from it.
