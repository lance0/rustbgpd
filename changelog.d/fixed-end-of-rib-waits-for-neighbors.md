### Fixed

- After a planned restart, a Graceful Restart helper that reconnected before
  the neighbor its routes came from no longer loses those routes until that
  neighbor is back. End-of-RIB toward helpers now
  [waits](../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors)
  until every configured Graceful Restart neighbor of the family has returned
  and sent its own: for up to 30 seconds after the start if one does not
  return, and up to the end of the restart-marker window if one returns but
  never sends End-of-RIB. For that time a helper also keeps routes that were
  withdrawn while rustbgpd was down.
