### Fixed

- Advertised route listings now show the source's current RPKI origin and
  ASPA validation states after cache updates, including grouped peers and
  when the wire route is unchanged so no UPDATE is sent. If the source is
  gone or its Add-Path candidates disagree, the view keeps the last
  advertised state.
