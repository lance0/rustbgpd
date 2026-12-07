### Changed

- During a grouped route-server export-policy change, a receiver keeps its
  advertised-count correction when the transition proves that the same routes
  remain visible to it. Other moves still recount affected routes.
