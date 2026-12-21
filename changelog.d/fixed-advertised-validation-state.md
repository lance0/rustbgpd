### Fixed

- Advertised route listings now show the source's current RPKI origin and
  ASPA validation states after cache updates, including grouped peers and
  when the wire route is unchanged so no UPDATE is sent. Add-Path candidates
  use their retained source path identity, so differing candidate verdicts
  stay distinct. If the source is gone, the view keeps the last advertised
  state. Single-best listings can still show the local winner's verdicts
  when a client received a different path from the same peer.
