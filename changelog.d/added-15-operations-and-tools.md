### Added

- [`rbgp config
  import`](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp)
  translates reflector clients and cluster ID from FRR, BIRD and GoBGP, plus
  FRR graceful restart, VPN, labeled unicast and EVPN. `Defaults to check
  before cutover` (JSON `defaults`) does not affect exit status.
- [Doctor](../docs/reference/operations.md#what-doctor-can-and-cannot-see)
  format 2 bundles add pending confirmations, restart delays, reload times,
  the first `.rpol` error and Linux TCP MD5 and minimum TTL drops. Check
  policy, communities and peer identities before sharing.
- The example Prometheus rules add alerts for lost logs, gRPC certificate
  expiry, repeated RPC failures and rollbacks. The empty inbound alert now
  matches `job` too. On `BgpEventStreamLagged`, reopen the watch before
  taking a fresh snapshot.
- `rbgp policy explain`, `rbgp rib --prefix PREFIX advertised PEER --explain`
  and MCP `rbgp_explain_import`/`rbgp_explain_export` explain up to 32
  unmatched TOML statements per policy and count omissions. MCP
  `error.data.reason` carries the daemon's `NOT_FOUND` reason when available.
  For `NO_PATHS`, `rbgp_explain_best_path` suggests the global view or
  Adj-RIB-In.
- [Export explain](../docs/how-to/explain.md) without `--source-peer` flags
  other possible Add-Path exports even at a limit of one, unless missing
  policy or a prefix limit blocks all paths, or OTC or a wire encoding
  rejection takes the only slot. gRPC, CLI and MCP expose `add_path_send_max` (zero
  omitted in JSON) and a separate `prefix_admission` gate for prefix-wide
  stops.
- `rbgp neighbor PEER` shows sent routes by family
  (`prefixes_sent_by_family`). `prefixes_sent` remains unicast only. Neighbor
  and FlowSpec output with `--json-version 2` uses `rbgp-json/2.1`.
- [Compare VPNv4, VPNv6 and EVPN types
  1–5](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection) for one
  reflector client with `rbgp diff snapshot from-bgp` and `rbgp diff
  snapshots`. `from-bgp` checks UPDATEs, mandatory attributes and next hops
  both ways but counts only reflector routes and End-of-RIB. The receiver's
  OPEN limits message size. Malformed capabilities cannot enable extended
  messages or four-octet ASNs.
- `rbgp rpki caches` (`Expire(s)`) and `ListCaches`
  (`effective_expire_seconds`) report retention, not time left. MCP adds
  `rbgp_list_rpki_caches`.
- For lease, mutation window and event stream limits (`RESOURCE_EXHAUSTED`),
  [ErrorInfo](../docs/reference/api.md#error-taxonomy) gives the limit and
  reason: `LEASE_OWNER_LIMIT`, `LEASE_KEY_LIMIT`, `OWNER_WINDOW_LIMIT`,
  `GLOBAL_WINDOW_LIMIT` or `WATCH_EVENTS_STREAM_LIMIT`.
- [Go](../examples/api-go/README.md) (1.26+) and
  [TypeScript](../examples/api-ts/README.md) clients watch before reading
  state. The Go, Python and TypeScript examples restart a paged listing
  when a restarted daemon rejects a continuation token with `INVALID_ARGUMENT`.
  The Go controller leases a blackhole and guarded FlowSpec rule,
  renews from `lease_remaining_ms`, reads back lost replies, replays one pass
  at a time after restart and cleans up on Ctrl-C.
  [Ansible](../docs/how-to/manage-with-ansible.md) checks confirmation ID and
  rollback result before declaring success.
- `graceful restart withheld` names peers and families still awaiting [import
  replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart)
  at disconnect.
- `ExplainBestPath` adds `google.rpc.ErrorInfo` (domain `rustbgpd`) to
  `NOT_FOUND`: `PEER_NOT_REGISTERED` for an unknown scoped peer or `NO_PATHS`
  for no candidates. `rbgp` uses it for the rejected-routes hint, falling back
  to message text with older daemons.
- Doctor flags exhausted file descriptors and, like the expiry counter,
  separates `literal:_other` from overflow. `rbgp top` help scrolls with
  arrows, `j`/`k` or Page Up/Down.
- MCP explanations add policy traces, evictions, ORR, ASPA and Add-Path.
  `rbgp_test_policy` reports clamping and samples cut at 100.
  `error.data.retryable` is true for page changes and resyncs, false for TLS
  failures and shutdown.
- Export explain warns of mapped IPv4 hops on IPv6 routes and missing Extended
  Next Hop negotiation. CLI errors explain mixed transactions, import replay
  waits, missing `retain_pre_policy`, `.rpol` errors, conflicting FlowSpec
  actions and `REVISION_MISMATCH`.
