### Fixed

- Configuration transactions now reset affected dynamic sessions after a
  reflector client role change even when the range starts at the router ID.
  With `orr_vantage = "peer_address"`, members could previously keep their old
  role until they reconnected on their own.
