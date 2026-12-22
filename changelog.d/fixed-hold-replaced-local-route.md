### Fixed

- A client in an update group no longer keeps a deleted local RTBH or host
  route for the whole Graceful Restart selection deferral. This happened when
  the client was too slow to take the deletion, another route for the same
  prefix had replaced it in the group, and the deferral then started. The
  client now gets the withdrawal as soon as it catches up, and the replacement
  when the deferral ends.
