### Fixed

- A reload now repairs an EVPN runtime model left partly applied by a failed
  decomposed change: it converges the model back to the file that describes
  the state before the change instead of reporting no change. A reload that
  takes the generation route for unrelated changes does not repair it and
  warns. **Operator-visible:** an `ApplyEvpnRuntime` change is runtime-only; a
  later reload of the unchanged file reverts it, so put a lasting change in
  the configuration file. A multi-step change no longer announces a segment
  added by a later step before its link is checked.
