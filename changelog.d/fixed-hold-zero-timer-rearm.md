### Fixed

- A negotiated hold time of 0 no longer re-arms a 240 s hold timer when the
  peer's OPEN is processed as the initial hold timer expires, so the session
  stays up instead of closing later with NOTIFICATION 4/0.
