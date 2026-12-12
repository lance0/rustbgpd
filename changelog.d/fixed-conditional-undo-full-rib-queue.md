### Fixed
- **Peer manager / conditional advertisements:** Rolling back conditional
  advertisements after a failed reload or policy catalog edit no longer gives
  up after 5 seconds and exits with status 70 when the RIB's queue is
  temporarily full. The rollback now waits for queue room while continuing to
  answer health checks and neighbor queries, restores the previous conditional
  advertisements once the RIB catches up, and still exits with status 70 if
  the RIB exits or drops the acknowledgement.
