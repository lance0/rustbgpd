### Fixed

- A client with Add-Path send no longer keeps a stale record of a path its
  BGP Role blocked when that path leaves and the client's other paths stay the
  same. The RIB now reports the block again if the path returns.
