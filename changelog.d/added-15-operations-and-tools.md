### Added

- [Config import](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp)
  reads FRR, BIRD and GoBGP reflector settings and FRR GR, VPN, labeled
  unicast and EVPN. JSON `defaults` does not affect exit status.
- [Doctor](../docs/reference/operations.md#what-doctor-can-and-cannot-see)
  adds format 2 bundles and checks confirmation, restart, reload, `.rpol`,
  TCP MD5, TTL and file descriptors. `rbgp top` help scrolls.
- New alerts cover lost logs, certificate expiry, RPC failures and rollbacks.
  Empty inbound matches `job` too. On `BgpEventStreamLagged`, reopen the
  watch before taking a snapshot.
- CLI and MCP show unmatched TOML statements and omission counts.
  [Export explain](../docs/how-to/explain.md) flags alternate Add-Path
  exports, mapped hops and missing Extended Next Hop negotiation.
- `rbgp neighbor PEER` adds `prefixes_sent_by_family`.
- [Compare VPNv4, VPNv6 and EVPN types 1–5](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection)
  with `rbgp diff snapshot from-bgp` and `rbgp diff snapshots`. Only
  reflector routes and End-of-RIB count. Both directions check mandatory
  attributes, next hops and negotiated capabilities.
- `rbgp rpki caches`, `ListCaches` and MCP `rbgp_list_rpki_caches` report
  retention, not time left.
- [ErrorInfo](../docs/reference/api.md#error-taxonomy) names lease, mutation
  and stream limits. MCP adds `error.data.reason`, `error.data.retryable`
  and policy, eviction, ORR, ASPA and Add-Path details.
- [Go](../examples/api-go/README.md) (1.26+) and [TypeScript](../examples/api-ts/README.md)
  show watch recovery. [Ansible](../docs/how-to/manage-with-ansible.md) checks rollback.
- `graceful restart withheld` names peers and families awaiting [import
  replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
