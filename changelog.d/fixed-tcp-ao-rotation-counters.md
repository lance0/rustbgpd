### Fixed

- TCP-AO key rotation no longer requires a session reset after an earlier
  authentication failure. Selection requires fresh verified traffic on the
  successor and no change in that key's failure count. Unsigned packets and
  unknown key IDs still count toward socket health but do not block rotation.
  Dual-stack listeners now enforce the 4,096-key inspection limit separately
  for IPv4 and IPv6 at bind and when adding keys.
