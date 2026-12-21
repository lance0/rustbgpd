### Fixed

- **A peer that reconnects under graceful restart is no longer refused while
  its old session schedules an outbound replay.** When a peer opened a new
  connection and its old session was still Established, the request to close
  the old session waited behind that work. An outbound replay can wait up to
  five seconds, but the request is withdrawn after 500 ms, so the new
  connection was dropped and the old session kept. The request now ends the
  replay with a retryable refusal, as other session closes do, and stops a
  shared update-group encode at its next slice.
