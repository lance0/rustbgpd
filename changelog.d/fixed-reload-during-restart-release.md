### Fixed

- A policy reload that arrives while a planned restart releases more than 4,096
  routes no longer waits 5 seconds and keeps one CPU core busy meanwhile. No
  release had this fault.
