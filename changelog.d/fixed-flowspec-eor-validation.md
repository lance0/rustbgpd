### Fixed

- After a planned restart with `[flowspec] validation = "rfc9117"`, FlowSpec
  End-of-RIB toward a Graceful Restart helper now waits for the unicast routes
  and for pending rule validation, up to 10 seconds past the end of the
  restart window. The helper no longer deletes kept FlowSpec rules before
  rustbgpd sends them again.
