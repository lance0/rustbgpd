### Fixed

- The Go and TypeScript API client examples now open the event watch before
  reading state, reconnect with backoff after `STREAM_LAGGED` gaps, stream
  ends, `UNAVAILABLE` and daemon restarts, retry transient read statuses,
  fail final statuses, restart `ABORTED` route walks, and show bearer-token
  and mTLS connection setup. They refuse to send a token to another host
  without TLS. See the
  [Go](../examples/api-go/README.md) and
  [TypeScript](../examples/api-ts/README.md) examples.
- The Birdwatcher adapter now emits BIRD's space-separated protocol
  `state_changed` timestamps for Alice-LG, includes `last_error` for
  non-Established peers, and removes received communities that look like the
  adapter's own reject and noexport reasons. Its README states the required
  `type = single_table` configuration, the `load_on_demand` default and the
  remaining Alice-LG field gaps.
- The API reference lists every native and gNMI RPC once with its access tier
  in an access-tier table, corrects the listener access matrix wording, and
  adds the required `[global.telemetry]` section to the candidate TOML in the
  config transaction examples. The
  [Grafana guide](../docs/how-to/grafana.md) explains why panels whose feature
  or event is absent have no series.
