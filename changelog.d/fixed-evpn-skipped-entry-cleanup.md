### Fixed

- A remote-MAC update whose write reply was lost no longer waits another
  pass when the next full read leaves out the bridge half and lists a
  per-VLAN copy.
- Shutdown flood cleanup reaches each VNI's flood entries by range instead of
  scanning every remaining entry for each missing VNI.
