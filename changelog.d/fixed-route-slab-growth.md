### Fixed

- Limit how many stored routes the RIB copies when a table grows. This
  reduces work during a burst of updates when many peers' advertised
  route tables grow at the same time.
