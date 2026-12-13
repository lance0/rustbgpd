### Fixed

- Advertised routes now show the source's current graceful restart flags, even
  when an unchanged refresh needs no UPDATE. If the source is gone or its
  Add-Path candidates disagree, the view keeps the last advertised flags.
