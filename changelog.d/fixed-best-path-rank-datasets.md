### Fixed

- `ExplainBestPath` now ranks all Add-Path candidates against the same export
  datasets. A refresh during the query could give a path a rank it would
  have had neither before nor after the refresh.
