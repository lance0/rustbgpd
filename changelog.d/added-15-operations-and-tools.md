### Added

- [`rbgp config
  import`](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp)
  reads FRR, BIRD and GoBGP reflector settings plus FRR GR, VPN, labeled
  unicast and EVPN. JSON `defaults` leaves exit status unchanged.
- [Doctor](../docs/reference/operations.md#what-doctor-can-and-cannot-see)
  adds format 2 bundles, confirmation, restart, reload, `.rpol`, TCP MD5, TTL
  and file descriptor diagnostics. It distinguishes `literal:_other` from
  overflow. `rbgp top` help scrolls.
- Prometheus examples alert on lost logs, expiring gRPC certificates, RPC
  failures and rollbacks. Empty inbound matches `job` too. After
  `BgpEventStreamLagged`, reopen the watch before taking a snapshot.
- CLI and MCP policy explanations include unmatched TOML statements and
  omission counts. [Export explain](../docs/how-to/explain.md) flags other
  possible Add-Path exports, mapped hops and missing Extended Next Hop
  negotiation.
- `rbgp neighbor PEER` adds `prefixes_sent_by_family`. Neighbor and FlowSpec
  use `rbgp-json/2.1` with `--json-version 2`.
- [Compare reflected VPNv4, VPNv6 and EVPN types
  1–5](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection) with `rbgp
  diff snapshot from-bgp` and `rbgp diff snapshots`. Both directions check
  mandatory attributes, next hops and negotiated capabilities. Only reflector
  routes and End-of-RIB count.
- `rbgp rpki caches` and `ListCaches` report retention, not time left. MCP
  adds `rbgp_list_rpki_caches`.
- [ErrorInfo](../docs/reference/api.md#error-taxonomy) identifies lease,
  mutation and event stream limits. MCP passes `error.data.reason` and
  distinguishes page changes and resyncs from TLS failures and shutdown via
  `error.data.retryable`.
- [Go](../examples/api-go/README.md) (1.26+) and
  [TypeScript](../examples/api-ts/README.md) examples watch before reading
  and, like Python, restart invalidated walks. Go shows blackhole and FlowSpec
  leases. [Ansible](../docs/how-to/manage-with-ansible.md) verifies
  confirmation and rollback.
- `graceful restart withheld` names peers and families awaiting [import
  replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
- MCP adds policy, eviction, ORR, ASPA and Add-Path details.
  `rbgp_test_policy` reports clamping and truncation at 100 samples.
