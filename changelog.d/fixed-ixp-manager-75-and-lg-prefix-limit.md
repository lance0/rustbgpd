### Fixed

- `rs-config-render` accepts exports of IXP Manager 7.5 and of every 7.4 and
  7.5 patch release. It refused all versions except 7.4.0, so the updates of a
  route server stopped after an upgrade of IXP Manager.
- `birdwatcher-adapter` reports the prefix limit of a session with one address
  family. IXP Manager's looking glass showed no limit for such a session.
