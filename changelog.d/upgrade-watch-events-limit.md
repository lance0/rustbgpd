### Upgrade notes

- The daemon now accepts 64 concurrent `WatchEvents` calls across all gRPC
  listeners. Additional calls return `RESOURCE_EXHAUSTED`. Share watches
  between consumers where possible. Each HTTP/2 connection also allows up to
  128 concurrent streams across all services.
