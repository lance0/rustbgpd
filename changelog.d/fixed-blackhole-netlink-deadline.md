### Fixed

- The BLACKHOLE discard worker bounds every kernel route request. If an
  install is not acknowledged, the worker keeps its ownership receipt until a
  fresh route dump establishes the outcome; an unacknowledged delete keeps
  ownership, and an unanswered dump retires the request socket without
  touching owned routes.
