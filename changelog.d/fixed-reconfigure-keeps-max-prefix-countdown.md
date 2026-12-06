### Fixed

- A neighbor reconfigure that fails with no effect, or whose failure is
  fully compensated, no longer cancels the peer's armed max-prefix restart
  countdown. Previously a peer latched down by max-prefix with an automatic
  restart stayed down until an explicit enable, while the failed
  reconfigure reported that nothing had changed. A successful reconfigure
  still cancels the old countdown, and so does a failure whose
  compensation is ambiguous.
