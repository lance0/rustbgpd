### Fixed

- If a VLAN interface appears with a different bridge or VLAN ID immediately after
  creation, rustbgpd leaves it in place and reports the mismatch.
