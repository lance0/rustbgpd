### Fixed

- A remote-MAC update no longer waits for another pass when the reply to its
  write was lost and the next full read leaves out the bridge half while
  listing per-VLAN copies.
- Shutdown flood cleanup reaches each VNI's flood entries by range instead of
  scanning every remaining entry for each missing VNI.
