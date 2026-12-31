### Added

- `rbgp config import` translates route reflectors: clients and cluster ID from
  FRR, BIRD and GoBGP, and from FRR also graceful restart, VPN, labeled unicast
  and EVPN. See the
  [migration guide](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp).
- `rbgp doctor` adds checks to format 2 bundles. They include pending
  confirmations, restart delays, reload timing, the first `.rpol` error
  and, on Linux, TCP MD5 and minimum TTL drops. Before sharing, check for
  policy, communities and peer identities. See [doctor visibility](../docs/reference/operations.md#what-doctor-can-and-cannot-see).
- New Prometheus alerts cover log loss, gRPC certificate expiry, repeated
  gRPC failures and rollbacks. Set `continuous_leases="true"` or
  `flowspec_full_export="true"` on targets that require them. Set
  `send_only="true"` to skip the empty inbound table alert, which now
  matches on `job` too.
  On `BgpEventStreamLagged`, reopen the watch before taking a fresh
  snapshot so you can reconcile changes during the read.
- `rbgp policy explain` and `rbgp rib --prefix PREFIX advertised PEER --explain`
  list the TOML statements that did not match and why, at most 32 for each
  policy. JSON adds `unmatched_statements`, `unmatched_statements_omitted` and
  `statements`. Exported `.rpol` traces count terms beyond 32 in
  `term_traces_omitted`.
  MCP `rbgp_explain_import` and `rbgp_explain_export` also list the
  unmatched TOML statements and the number omitted.
- MCP returns the daemon's `NOT_FOUND` reason in `error.data.reason`
  when available. For `NO_PATHS`, `rbgp_explain_best_path` suggests
  checking the global view or Adj-RIB-In.
- `rbgp rib --prefix PREFIX advertised PEER --explain` explains one path.
  Without `--source-peer`, it points to other possible Add-Path exports,
  even at a send limit of one. No hint appears if missing export policy or
  the prefix limit blocks all paths, or if OTC or an exact export
  rejection takes the only slot. gRPC, CLI JSON and MCP
  `rbgp_explain_export` report `add_path_send_max`
  (both JSON outputs omit zero) and, for a prefix-wide stop, a separate
  `prefix_admission` gate. See [explain](../docs/how-to/explain.md).
- `rbgp neighbor PEER` shows the routes sent in each family; the JSON and API
  field is `prefixes_sent_by_family`. `prefixes_sent` still counts unicast only.
  With `--json-version 2`, neighbor and FlowSpec commands report
  `rbgp-json/2.1`.
- `rbgp diff snapshot from-bgp` and `rbgp diff snapshots` compare VPNv4, VPNv6
  and EVPN types 1–5 sent to one reflector client. The receiver's OPEN sets
  the message size limit. `from-bgp` checks UPDATEs in both directions but
  counts routes and End-of-RIB markers only from the reflector.
  `from-mrt` refuses dumps with other families.
  `from-bmp` keeps AIGP and community Partial flags. Only snapshot-to-snapshot
  comparisons check those flags. See
  [ribdiff](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection).
- `rbgp rpki caches` and `ListCaches` show how long each cache's data is kept,
  as `Expire(s)` and `effective_expire_seconds`. This is not the time left.
  `rustbgpd-mcp` adds `rbgp_list_rpki_caches`.
- When an injection limit or the `WatchEvents` stream limit is reached,
  `RESOURCE_EXHAUSTED` carries an `ErrorInfo` with the limit in
  `metadata["limit"]`. Its reason is `LEASE_OWNER_LIMIT`, `LEASE_KEY_LIMIT`,
  `OWNER_WINDOW_LIMIT`, `GLOBAL_WINDOW_LIMIT` or `WATCH_EVENTS_STREAM_LIMIT`.
  See the [error table](../docs/reference/api.md#error-taxonomy).
- New [Go](../examples/api-go/README.md) (1.26+) and
  [TypeScript](../examples/api-ts/README.md) clients watch events before
  reading state. The [Ansible example](../docs/how-to/manage-with-ansible.md)
  checks its confirmation ID and rollback result before reporting success.
- The log line `graceful restart withheld` names a peer and the families whose
  routes were not yet checked against a changed import policy when the session
  dropped. See
  [import replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
