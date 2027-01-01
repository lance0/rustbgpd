### Fixed

- A change of RPKI or ASPA data now re-evaluates the accepted routes of a peer
  with `retain_pre_policy` even when `[rpki] local_revalidation` is off and the
  peer negotiated Route Refresh. A family that lacks only routes a
  received-prefix limit withheld replays locally instead of waiting for the
  peer; the withheld routes stay missing until announced again, as documented.
