### Fixed

- **DF election follows RFC 8584 when a peer repeats its DF Election
  community.** A Type 4 route with more than one now means the default
  algorithm. The daemon used the first one, and could disagree with other PEs
  about the DF.
