### Documentation

- [Config](../docs/reference/configuration.md): dynamic slot, restart
  selection and RPKI retry timers. [Overlapping
  changes](../docs/reference/operations.md#when-config-changes-overlap):
  reload, API, datasets, confirmation and blocked aborts. [Known
  issues](../docs/reference/known-issues.md): reload waits after losing a
  large peer.
- [API](../docs/reference/api.md): retries, lost confirmations, event gaps and
  guarded FlowSpec renewals. For empty audit `request_summary`, check `result`
  for denial, early failure or cancellation.
- [v1 scope](../docs/reference/v1-stable-contract.md): ports, paths,
  environment and RFC corrections in minor releases. Replay process-local
  injections after restart. Advertised does not prove wire delivery. Never
  reuse a deleted FlowSpec key's revision: late deletes can remove
  replacements.
- `rustbgpd(8)`: no default for `[global].listen_port`. The security reference
  lists native gRPC mTLS clients with ML-DSA certificate support. Prefer
  AES-CMAC or HMAC-SHA-256 for new TCP-AO keys. Existing certificates and keys
  still work.
- [CLI exits](../crates/cli/README.md#exit-codes): general errors for `policy
  check`, `test`, `compare` and `fmt`. JSON excludes stderr and incomplete
  streams; no common error envelope. Give [`peer-group set
  --from-file`](../crates/cli/README.md#peers-and-bfd) the full definition:
  `get --json` fails on `name` and inline policy counts. Stripping them clears
  inline policies.
- BMP and MRT snapshots compare only the global hop in an IPv6 pair.
- Policy, reflector, EVPN and route-server cookbooks omit prompts. The [policy
  quickstart](../docs/cookbook/policy-quickstart.md#eight-filters-to-adapt)
  uses `rbgp reload`. Repeating `RS:101`, `RS:102` or `RS:103` prepends twice.
  Compare [40 policies](../docs/cookbook/policy-side-by-side.md) in `.rpol`,
  BIRD 2.20.1 and FRR 10.7.1.
- New: [common tasks](../docs/how-to/common-tasks.md),
  [reflector](../docs/cookbook/route-reflector.md#cutover-and-rollback) and
  [route-server](../docs/cookbook/route-server-migration.md) cutover,
  [reflector pairs](../docs/cookbook/rr-pair-day2.md), Kubernetes
  [deployment](../docs/how-to/deployment.md#kubernetes-probes) and
  [peers](../docs/cookbook/kubernetes-clusters.md),
  [interop](../docs/reference/older-neighbors.md).
- [Deployment](../docs/how-to/deployment.md): rollback, mixed versions, host
  replacement and disk failures. Check systemd's binary after upgrades.
  [Sizing](../docs/how-to/size-a-host.md): 2,000 peers, reconnects and Linux
  limits. [VTEP setup](../docs/how-to/evpn-vtep-setup.md) disables VXLAN
  bridge port MAC learning. Clear drains with `SetGracefulShutdown` `enabled =
  false`, not `clear`.
