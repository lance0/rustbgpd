### Fixed

- `rbgp doctor` now shows why the daemon refused a request when the reason
  names `page_token`, for example `invalid page_token`, and why the daemon
  repeated a page while listing neighbors or dynamic ranges. If it still hides
  a message that can hold a credential, it keeps the gRPC status code. Before,
  the whole error read `[REDACTED]`, including the reason given for a repeated
  page. The section states in `manifest.json` now hide such messages too, and
  where the health and transaction checks hide such a message they keep the
  gRPC status code.
