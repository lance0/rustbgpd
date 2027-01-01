### Added

- A `bmp_switch_pending` gauge and an `rbgp doctor` check report when an accepted
  live BMP collector change is still being applied. The reload or transaction
  reports configuration success while the background switch runs; BGP sessions
  continue and unchanged collectors keep their sessions.
