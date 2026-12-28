### Fixed

- `rbgp doctor` now shows why the daemon refused a request when the reason
  names `page_token`, for example `invalid page_token`. If it still hides a
  message that can hold a credential, it keeps the gRPC status code. Before,
  the whole error read `[REDACTED]`. The health and transaction
  checks and the section states in `manifest.json` now hide such messages too.
