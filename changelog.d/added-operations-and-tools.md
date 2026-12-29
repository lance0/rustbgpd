### Added

- `rbgp config import` translates route reflectors: clients and cluster ID from
  FRR, BIRD and GoBGP, and from FRR also graceful restart, VPN, labeled unicast
  and EVPN. See the
  [migration guide](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp).
- `rbgp doctor` reports many more problems, such as pending confirmations,
  rollbacks, lost log lines and malformed updates. Scripts that read format 2
  bundles should accept extra checks. See
  [doctor visibility](../docs/reference/operations.md#what-doctor-can-and-cannot-see).
- Doctor bundles add restart delays, reload timing, the first `.rpol` error and,
  on Linux, TCP MD5 and minimum TTL drop counters. Review a bundle before you
  share it: policy, communities and peer identities stay visible.
- Prometheus rules warn about lost log lines, expiring gRPC server certificates,
  repeated gRPC failures, and unexpected or failed configuration rollbacks.
- `rbgp policy explain` and `rbgp rib --prefix PREFIX advertised PEER --explain`
  list the TOML statements that did not match and why, at most 32 for each
  policy. JSON adds `unmatched_statements`, `unmatched_statements_omitted` and
  `statements`. Exported `.rpol` traces count terms beyond 32 in
  `term_traces_omitted`.
- `rbgp rib --prefix PREFIX advertised PEER --explain` without `--source-peer`
  explains only one path. If export stops it but an Add-Path neighbor can still
  get others, a new line says so. JSON and API add `add_path_send_max`. See
  [explain](../docs/how-to/explain.md).
- `rbgp neighbor PEER` shows the routes sent in each family; the JSON and API
  field is `prefixes_sent_by_family`. `prefixes_sent` still counts unicast only.
  With `--json-version 2`, neighbor and FlowSpec commands report
  `rbgp-json/2.1`.
- `rbgp diff snapshot from-bgp` and `rbgp diff snapshots` compare VPNv4, VPNv6
  and EVPN types 1–5 sent to one reflector client. `from-mrt` refuses a dump
  with other route families. `from-bmp` now keeps AIGP and the Partial flag of
  communities, so a comparison can show new differences. See
  [ribdiff](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection).
- `rbgp rpki caches` and `ListCaches` show how long each cache's data is kept,
  as `Expire(s)` and `effective_expire_seconds`. This is not the time left.
  `rustbgpd-mcp` has the new tool `rbgp_list_rpki_caches`, and
  `rbgp_explain_export` shows the Add-Path limit (`add_path_send_max`).
- When an injection limit or the `WatchEvents` stream limit is reached,
  `RESOURCE_EXHAUSTED` carries an `ErrorInfo` with the limit in
  `metadata["limit"]`. Its reason is `LEASE_OWNER_LIMIT`, `LEASE_KEY_LIMIT`,
  `OWNER_WINDOW_LIMIT`, `GLOBAL_WINDOW_LIMIT` or `WATCH_EVENTS_STREAM_LIMIT`.
  See the [error table](../docs/reference/api.md#error-taxonomy).
- New read-only API client examples for [Go](../examples/api-go/README.md) (Go
  1.26 or later) and [TypeScript](../examples/api-ts/README.md).
- The log line `graceful restart withheld` names a peer and the families whose
  routes were not yet checked against a changed import policy when the session
  dropped. See
  [import replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
