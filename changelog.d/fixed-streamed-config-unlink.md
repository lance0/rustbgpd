### Fixed

- Streamed config plan and apply now sync the spool directory after
  removing the temporary name and before writing any candidate bytes.
  If the sync fails, the request stops before accepting the candidate.
  A request that times out on stalled storage leaves at most one sync
  running; the next request waits for it until its own deadline.
