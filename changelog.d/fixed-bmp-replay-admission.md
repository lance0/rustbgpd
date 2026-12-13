### Fixed

- A refused `ReplayOutbound` no longer clears a BMP collector's view of the
  neighbor when the RIB cannot schedule the replay. Repeat the replay after
  a timeout or an error that says the view may be empty.
