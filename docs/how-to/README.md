# How-to

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Follow a procedure for a specific task.

[All documentation](../README.md)

- [Common tasks](common-tasks.md) — Manage exchange members, reflector clients, and FlowSpec rules.
- [Deployment](deployment.md) — Install, validate, reload, and upgrade a daemon.
- [Size a host](size-a-host.md) — Estimate memory, CPU, disk and file limits for a route server, reflector or FlowSpec controller.
- [Manage pairs of routers with Ansible](manage-with-ansible.md) — Keep configs in Git, change one router at a time, and undo a failed change.
- [Explain route decisions](explain.md) — Find why a route was selected, rejected, or advertised.
- [Check a config against recorded routes](offline-import-check.md) — See what the import side accepts before a member connects.
- [Compare advertised routes](ribdiff.md) — Compare a shadow route server with the incumbent, or two reflector captures.
- [Migrate GoBGP gRPC clients](migrate-gobgp-grpc-clients.md) — Port route injection, RIB queries, event streams, and FlowSpec rules.
- [Settlement watchdog](settlement-watchdog.md) — Recover when configuration settlement cannot be proved.
- [EVPN VTEP setup](evpn-vtep-setup.md) — Prepare bridge, VXLAN, and VRF interfaces.
- [EVPN VTEP troubleshooting](evpn-vtep-troubleshooting.md) — Diagnose the bidirectional VTEP dataplane.
- [Exchange Linux VRF routes over SRv6 (alpha)](srv6-vpn-edge.md) — Advertise VRF routes over SRv6 and install remote SID tunnels.
- [EVPN alpha-soak checklist](evpn-alpha-soak.md) — Historical: the VTEP confidence checklist from the gate-landing releases.
- [Grafana and alerting](grafana.md) — Import dashboards and load Prometheus alert rules.
- [Kernel dataplane runner](kernel-dataplane-runner.md) — Run the privileged Linux dataplane checks.
- [Rerun the route-server matrix](rerun-ixp-matrix.md) — Reproduce the cross-daemon benchmark and report a different result.
- [Fuzzing](fuzzing.md) — Build and run the parser fuzz targets.
- [Add a configuration field](config-knob-contributor-guide.md) — Cover validation, reload, persistence, and documentation.
- [Answer route questions from an AI agent](mcp-server.md) — Expose the explain surfaces to an MCP host, read-only.

For complete deployment recipes, browse the [scenario cookbook](../cookbook/README.md).
