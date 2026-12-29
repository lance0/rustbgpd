### Documentation

- The [configuration reference](../docs/reference/configuration.md) explains
  how long silent neighbors hold dynamic slots, which peers delay selection
  after restart and when an RPKI cache retry starts. The
  [API reference](../docs/reference/api.md) explains when to retry.
- Copy commands without prompts or sample output from the policy, reflector,
  EVPN and route-server cookbooks. The policy quickstart uses `rbgp reload`.
- New guides cover [common tasks](../docs/how-to/common-tasks.md),
  [reflector](../docs/cookbook/route-reflector.md#cutover-and-rollback) and
  [route-server](../docs/cookbook/route-server-migration.md) cutover,
  [reflector pairs](../docs/cookbook/rr-pair-day2.md),
  [Ansible](../docs/how-to/manage-with-ansible.md), Kubernetes
  [deployment](../docs/how-to/deployment.md#kubernetes-probes) and
  [neighbors](../docs/cookbook/kubernetes-clusters.md), and tests with
  [other BGP software](../docs/reference/older-neighbors.md).
- See [deployment](../docs/how-to/deployment.md) for rollback, mixed
  versions, machine replacement and disk failures. After a package upgrade,
  check which binary systemd runs. [Size a host](../docs/how-to/size-a-host.md)
  covers up to 2,000 neighbors, reconnects and Linux limits.
- [VTEP setup](../docs/how-to/evpn-vtep-setup.md) also turns off MAC learning
  on the VXLAN bridge port. To clear a drain, call `SetGracefulShutdown`
  with `enabled = false`, not `clear`.
- Do not repeat the route server's `RS:101`, `RS:102` or `RS:103` prepend
  rules in your own policy. You would prepend twice. See the
  [policy quickstart](../docs/cookbook/policy-quickstart.md#eight-filters-to-adapt).
