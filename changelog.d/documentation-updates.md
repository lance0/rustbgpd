### Documentation

- [Config](../docs/reference/configuration.md): dynamic slot timeouts, restart
  selection delays and RPKI retry timing. See [overlapping
  changes](../docs/reference/operations.md#when-config-changes-overlap) for
  reload, API, dataset, confirmed apply and blocked abort recovery; [known
  issues](../docs/reference/known-issues.md) for reload waits after losing a
  large peer.
- [API](../docs/reference/api.md): retries, lost confirmations, event gaps and
  guarded FlowSpec renewals. For empty audit `request_summary`, check `result`
  for denial, early failure or cancellation.
- [v1 scope](../docs/reference/v1-stable-contract.md) covers specific ports,
  paths and environment variables. Replay process-local injections after
  restart. Advertised does not mean captured on wire. Minor releases may
  correct documented RFC deviations. Never reuse a deleted FlowSpec key's
  revision: a late delete can remove its replacement.
- `rustbgpd(8)` requires `[global].listen_port` (no default). The security
  reference lists native gRPC mTLS clients supporting ML-DSA certificates.
  Prefer AES-CMAC or HMAC-SHA-256 for new TCP-AO keys. Existing certificates
  and keys still work.
- [CLI exits](../crates/cli/README.md#exit-codes) cover general errors for
  `policy check`, `test`, `compare` and `fmt`. JSON results exclude stderr
  text and incomplete streams; no common error envelope. For [`peer-group set
  --from-file`](../crates/cli/README.md#peers-and-bfd) use the full
  definition, not `get --json`: `name` and inline policy counts fail
  validation, and stripping them clears inline policies.
- BMP and MRT snapshots compare only the global hop in an IPv6 pair. BGP-LS
  Attribute 29 with only a Partial flag error gets attribute discard (RFC 9552
  §8.2.2).
- Copy commands without prompts from the policy, reflector, EVPN and
  route-server cookbooks. The [policy
  quickstart](../docs/cookbook/policy-quickstart.md#eight-filters-to-adapt)
  uses `rbgp reload`. Repeating `RS:101`, `RS:102` or `RS:103` prepends twice.
  Compare [40 policies](../docs/cookbook/policy-side-by-side.md) in `.rpol`,
  BIRD 2.20.1 and FRR 10.7.1.
- New guides: [common tasks](../docs/how-to/common-tasks.md),
  [reflector](../docs/cookbook/route-reflector.md#cutover-and-rollback) and
  [route-server](../docs/cookbook/route-server-migration.md) cutover,
  [reflector pairs](../docs/cookbook/rr-pair-day2.md),
  [Ansible](../docs/how-to/manage-with-ansible.md), Kubernetes
  [deployment](../docs/how-to/deployment.md#kubernetes-probes) and
  [peers](../docs/cookbook/kubernetes-clusters.md),
  [interop](../docs/reference/older-neighbors.md).
- [Deployment](../docs/how-to/deployment.md): rollback, mixed versions, host
  replacement and disk failures. Check systemd's binary after upgrades.
  [Sizing](../docs/how-to/size-a-host.md) covers 2,000 peers, reconnects and
  Linux limits. [VTEP setup](../docs/how-to/evpn-vtep-setup.md) disables MAC
  learning on the VXLAN bridge port. Clear drains with `SetGracefulShutdown`
  `enabled = false`, not `clear`.
