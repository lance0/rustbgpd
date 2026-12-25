### Fixed

- After a planned restart, a deleted RTBH route now leaves a client whose
  export policy changed while the daemon still waited for End-of-RIB. In two
  cases, the client could keep the RTBH route, and so drop the traffic, until
  the wait had ended and the routes of the old policy were withdrawn: when the
  RIB had no space to record what it had sent to the client, and when a learned
  route for the same prefix took the RTBH route's place after the wait for that
  family, before those withdrawals.
