### Documentation

- The [configuration](../docs/reference/configuration.md),
  [reload](../docs/reference/reload-matrix.md), [CLI](../crates/cli/README.md)
  and [API](../docs/reference/api.md) references, the
  [JSON Schema](../docs/reference/rustbgpd.schema.json) and the metric tables
  now match the daemon. The API reference says for each error when to retry and
  when to stop.
- New and longer guides cover [common tasks](../docs/how-to/common-tasks.md),
  [reflector](../docs/cookbook/route-reflector.md#cutover-and-rollback) and
  [route-server](../docs/cookbook/route-server-migration.md) cutover,
  maintenance of [reflector pairs](../docs/cookbook/rr-pair-day2.md),
  [Ansible](../docs/how-to/manage-with-ansible.md) for router pairs,
  [deployment on Kubernetes](../docs/how-to/deployment.md#kubernetes-probes),
  [Kubernetes clusters as neighbors](../docs/cookbook/kubernetes-clusters.md)
  (MetalLB, Cilium, Calico, kube-router) and test results for 28 releases of
  [other BGP software](../docs/reference/older-neighbors.md).
- The deployment guide says what to do before a
  [rollback](../docs/how-to/deployment.md#rollback), what is safe while `rbgp`
  and the daemon have
  [different versions](../docs/how-to/deployment.md#upgrade), how to
  [replace a lost machine](../docs/how-to/deployment.md#replace-the-machine) and
  what to do about a
  [full or read-only disk](../docs/how-to/deployment.md#full-or-read-only-disk).
- [Size a host](../docs/how-to/size-a-host.md) covers up to 2,000 neighbors,
  simultaneous reconnects and Linux limits. The
  [route-server guide](../docs/cookbook/route-server.md) says when a control
  community adds work for other routes.
- The [VTEP setup](../docs/how-to/evpn-vtep-setup.md) now also turns off MAC
  learning on the VXLAN bridge port.
- To clear a drain through the API, call `SetGracefulShutdown` with
  `enabled = false`. The reference named a `clear` field that does not exist.
- Do not use the large communities `RS:101`, `RS:102` or `RS:103` in your own
  prepend policy for route-server clients. The daemon acts on them itself, so
  the path is prepended twice. See the
  [policy quickstart](../docs/cookbook/policy-quickstart.md#eight-filters-to-adapt).
