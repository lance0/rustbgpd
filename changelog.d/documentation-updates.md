### Documentation

- [Config](../docs/reference/configuration.md), [overlapping
  changes](../docs/reference/operations.md#when-config-changes-overlap),
  [known issues](../docs/reference/known-issues.md): timers and reload waits.
- [API](../docs/reference/api.md), [v1
  scope](../docs/reference/v1-stable-contract.md): replay injections after
  restart; never reuse a deleted FlowSpec key's revision. For empty audit
  `request_summary`, check `result`. Advertised does not prove delivery.
- `rustbgpd(8)`: no default for `[global].listen_port`. Security reference
  covers ML-DSA native gRPC mTLS. Prefer AES-CMAC or HMAC-SHA-256 for new
  TCP-AO keys.
- [CLI exits](../crates/cli/README.md#exit-codes): JSON excludes stderr and
  incomplete streams. [`peer-group set
  --from-file`](../crates/cli/README.md#peers-and-bfd) needs the full
  definition. `get --json` fails on `name` and inline policy counts.
  Stripping them clears inline policies.
- [Policy quickstart](../docs/cookbook/policy-quickstart.md#eight-filters-to-adapt)
  uses `rbgp reload`. Repeating `RS:101`, `RS:102` or `RS:103` prepends twice.
- New: [common tasks](../docs/how-to/common-tasks.md),
  [reflector](../docs/cookbook/route-reflector.md#cutover-and-rollback),
  [route-server](../docs/cookbook/route-server-migration.md),
  [reflector pairs](../docs/cookbook/rr-pair-day2.md), Kubernetes
  [deployment](../docs/how-to/deployment.md#kubernetes-probes),
  [peers](../docs/cookbook/kubernetes-clusters.md),
  [interop](../docs/reference/older-neighbors.md),
  [deployment](../docs/how-to/deployment.md),
  [sizing](../docs/how-to/size-a-host.md),
  [VTEP setup](../docs/how-to/evpn-vtep-setup.md) (disable bridge port MAC
  learning on VXLAN ports).
- Check systemd's binary after upgrades. Clear drains with
  `SetGracefulShutdown` `enabled = false`, not `clear`.
