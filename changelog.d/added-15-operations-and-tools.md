### Added

- [`rbgp config
  import`](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp)
  reads FRR, BIRD and GoBGP reflector settings and FRR GR, VPN, labeled
  unicast and EVPN. JSON `defaults` does not affect exit status.
- [Doctor](../docs/reference/operations.md#what-doctor-can-and-cannot-see)
  bundles (format 2) add confirmation, restart, reload, `.rpol`, TCP MD5 and
  TTL diagnostics. Review policy, communities and identities before sharing.
- Prometheus examples alert on lost logs, expiring gRPC certificates, RPC
  failures and rollbacks. Empty inbound matches `job` too. After
  `BgpEventStreamLagged`, reopen the watch before taking a snapshot.
- CLI and MCP import/export explanations show up to 32 unmatched TOML
  statements per policy and count omissions. [Export
  explain](../docs/how-to/explain.md) flags other possible Add-Path exports,
  mapped hops and missing Extended Next Hop negotiation. See
  `add_path_send_max` and `prefix_admission` for limits.
- `rbgp neighbor PEER` adds `prefixes_sent_by_family`. `prefixes_sent` stays
  unicast only. Neighbor and FlowSpec use `rbgp-json/2.1` with `--json-version
  2`.
- [Compare reflected VPNv4, VPNv6 and EVPN types
  1–5](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection) with `rbgp
  diff snapshot from-bgp` and `rbgp diff snapshots`. Both directions undergo
  validation. Only reflector routes and End-of-RIB count.
- `rbgp rpki caches` and `ListCaches` report retention, not time left. MCP
  adds `rbgp_list_rpki_caches`.
- [ErrorInfo](../docs/reference/api.md#error-taxonomy) identifies lease,
  mutation and event stream limits. `ExplainBestPath` distinguishes
  `PEER_NOT_REGISTERED` from `NO_PATHS`. MCP passes the reason in
  `error.data.reason`.
- [Go](../examples/api-go/README.md) (1.26+) and
  [TypeScript](../examples/api-ts/README.md) examples watch before reading
  and, like Python, restart invalidated walks. Go demonstrates blackhole and
  FlowSpec leases. [Ansible](../docs/how-to/manage-with-ansible.md) verifies
  confirmation and rollback.
- `graceful restart withheld` identifies peers and families awaiting [import
  replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
- Doctor flags file descriptor exhaustion and distinguishes `literal:_other`
  from overflow. `rbgp top` help scrolls.
- MCP adds policy, eviction, ORR, ASPA and Add-Path details.
  `rbgp_test_policy` reports clamping and truncation at 100 samples.
  `error.data.retryable` distinguishes page changes and resyncs from TLS
  failures and shutdown.
