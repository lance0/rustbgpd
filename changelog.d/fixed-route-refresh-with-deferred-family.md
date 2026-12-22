### Fixed

- While route selection for one family is deferred, a neighbor that had missed
  an update and then asked for another, already released family again could get
  that ROUTE-REFRESH answer only once the deferred family was released, if the
  answer could not be sent at once. It is now retried on its own.
