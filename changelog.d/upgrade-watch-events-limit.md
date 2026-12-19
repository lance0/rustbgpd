### Upgrade notes

- The daemon now accepts 64 concurrent `WatchEvents` calls across all gRPC
  listeners. One client can use all 64 slots. Additional watches that reach
  the handler return `RESOURCE_EXHAUSTED`. Share watches where possible.
  At the HTTP/2 limit of 128 streams per connection across all services,
  calls can wait or hit their deadline without receiving `RESOURCE_EXHAUSTED`.
  Use a separate connection for ordinary calls if you keep many streams open.
  When the gRPC server stops or restarts, it releases watch slots and reports
  `UNAVAILABLE`. `rbgp watch` exits nonzero. Reconnect and check retained
  history for missed events where available.
