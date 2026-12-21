### Fixed

- An unanswered hourly RTR v2 probe no longer prevents a working v1 cache
  from refreshing origin validation data. The client returns to v1 while
  the cache data is still valid and waits another hour before trying v2 again.
