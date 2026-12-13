### Fixed

- A reload now repairs an EVPN runtime model left partly applied by a failed
  decomposed change. Reloading the file that describes the running state
  converges the model back to it instead of reporting no change, and a reload
  that only changes neighbors or policy warns that the repair is still pending.
  **Operator-visible:** an `ApplyEvpnRuntime` change is runtime-only, so a
  later reload of the unchanged file reverts it.
