# rustbgp documentation

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Find guides, references and test results for the `rustbgpd` daemon,
the `rbgp` command line tool and the rustbgp libraries.

## Contents

[On call](#on-call) · [Tutorials](#tutorials) · [How-to](#how-to) · [Reference](#reference) · [Explanation](#explanation) · [Evidence](#evidence) · [Project](#project)

## On call

| Symptom or task | Start here |
|---|---|
| Session stays in Connect or Active | [Check reachability, MD5 and GTSM](reference/operations.md#debugging-a-session-that-wont-establish) with `rbgp neighbor PEER` and `rbgp doctor`. |
| Session flaps | [Find the last reset reason and recent transitions](cookbook/peer-flap-triage.md#2-read-the-session-event-history) with `rbgp events sessions --neighbor PEER`. |
| Memory is high or rising | [Compare it with the route counts, then look for a slow peer](reference/operations.md#memory-is-high). |
| Disk full during a config write | [Compare the running config with the saved file before retrying](how-to/deployment.md#full-or-read-only-disk). |
| Session up, zero routes | Check [negotiated families](reference/operations.md#check-session-status) with `rbgp neighbor PEER`, then [rejections](how-to/explain.md#filtered-routes) with `rbgp rib received PEER --rejected`. |
| Missing prefix | [Why did this path win?](how-to/explain.md#best-path-explain) · [Did we advertise it to this member or client?](how-to/explain.md#export-explain) · [Which import rule matched?](how-to/explain.md#import-explain) · [Rule hit counters](reference/rpol-language.md#live-per-term-policy-counters) |
| Exchange member | [Transparent ASN and next hop, alternate paths](cookbook/route-server.md) · [Skip one ASN with a large community](cookbook/route-server.md#member-set-control-communities) · [Prefix limits and warnings](reference/operations.md#peer-max-prefix-exceeded) · [RPKI and ROA changes](cookbook/route-server.md#before-the-first-rpki-table-arrives) |
| Member sessions | [Share timers](reference/configuration.md#peer-groups) · [Refresh without a reset](reference/operations.md#refresh-inbound-re-evaluate-import-policy) · [Maintenance and shutdown reason](reference/operations.md#enable--disable-a-peer) · [Compare with BIRD without advertising](cookbook/route-server-shadow-pilot.md#zero-blast-radius-precisely) |
| Route reflector | [iBGP clients, cluster ID and next hop](reference/configuration.md#route-reflector-rfc-4456) · [Loops and missing routes](cookbook/route-reflector.md#failure-modes) · [Send two paths with Add-Path](cookbook/route-reflector.md#prepare-for-the-failure-of-an-exit) · [Plan a graceful restart](reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors) · [Stale routes after restart](reference/operations.md#graceful-restart) · [Compare reflectors](cookbook/route-reflector.md#shadow-trial) |
| FlowSpec | [Enable IPv4 or IPv6 and check limits](reference/configuration.md#flowspec-rfc-8955) · [List, drop, rate-limit or withdraw](how-to/common-tasks.md#flowspec-rules) · [Expiry and replay after restart](how-to/migrate-gobgp-grpc-clients.md#handle-controller-and-daemon-restarts) |
| Change the daemon | [Check a file without starting](how-to/deployment.md#config-validation-workflow) · [Preview resets, reload or check what stayed active](how-to/deployment.md#operational-checks) · [Automatic rollback if you lose access](../crates/cli/README.md#config-transactions) · [Undo a config change](reference/operations.md#the-transactional-quartet-check-compare-commit-confirmed-rollback) · [Upgrade or roll back the binary](how-to/deployment.md#package-upgrade-and-rollback) |
| Monitoring | [Connect and verify a BMP collector](reference/configuration.md#bmp) · [Which alerts should page?](how-to/grafana.md#alert-rules) · [Readiness vs liveness](reference/operations.md#http-probes) · [Neighbor uptime in JSON](reference/operations.md#check-session-status) · [CLI exit codes](../crates/cli/README.md#exit-codes) · [JSON logs](reference/configuration.md#globaltelemetry) · [Limit MRT dumps on disk](reference/configuration.md#retention-and-disk-growth) |
| Remote access | [Read-only looking glass](reference/security.md#looking-glass-adapter) · [CLI CA and client certificate](../crates/cli/README.md#connection-and-authentication) · [Rotate the server certificate](reference/configuration.md#globaltelemetrygrpc_tcp) |

## Tutorials

Learn by running a small example.

| Page | Scope |
|------|-------|
| [Quickstart](tutorials/quickstart.md) | [Bring up one test peer](tutorials/quickstart.md#bring-up-a-test-peer) and [verify the session](tutorials/quickstart.md#4-verify) with `rbgp summary`. |
| [Operator labs](tutorials/operator-labs.md) | Introduce a local policy fault, explain the rejected routes, and recover. |
| [Docker Compose demo](../examples/docker-compose/README.md) | Run rustbgpd and an FRR peer together. |
| [EVPN leaf example](../examples/evpn-vtep-leaf/README.md) | Follow a leaf-mode configuration walkthrough. |
| [Linux edge FIB example](../examples/linux-edge-fib/README.md) | Install selected BGP best routes into a Linux table with `[[fib_tables]]`. |

## How-to

Follow a procedure for a specific task.

| Page | Scope |
|------|-------|
| [Common tasks](how-to/common-tasks.md) | [Member timers, refresh and maintenance](how-to/common-tasks.md#exchange-members), [filters](how-to/common-tasks.md#exchange-filters-and-routes), [reflector clients](how-to/common-tasks.md#route-reflector-clients), and [FlowSpec rules](how-to/common-tasks.md#flowspec-rules). |
| [Size a host](how-to/size-a-host.md) | Estimate memory, CPU, disk and file limits for a route server, reflector or FlowSpec controller. |
| [Deployment](how-to/deployment.md) | Install, validate, reload, upgrade, [rotate keys or replace a router](how-to/deployment.md#rotate-keys-or-replace-a-router). |
| [Manage pairs of routers with Ansible](how-to/manage-with-ansible.md) | Keep configs in Git, change one router at a time, and undo a failed change. |
| [Explain route decisions](how-to/explain.md) | Find why a route was selected, rejected, or advertised. |
| [Check a config against recorded routes](how-to/offline-import-check.md) | See what the import side accepts before a member connects. |
| [Compare advertised routes](how-to/ribdiff.md) | Compare route servers or [two reflector captures](how-to/ribdiff.md#compare-two-wire-captures). |
| [Migrate GoBGP gRPC clients](how-to/migrate-gobgp-grpc-clients.md) | Port route injection, RIB queries, event streams, and FlowSpec rules. |
| [Settlement watchdog](how-to/settlement-watchdog.md) | Recover when configuration settlement cannot be proved. |
| [SRv6 VPN edge (alpha)](how-to/srv6-vpn-edge.md) | Exchange Linux VRF routes and forward traffic in both directions. |
| [EVPN VTEP setup](how-to/evpn-vtep-setup.md) | Prepare bridge, VXLAN, and VRF interfaces. |
| [EVPN VTEP troubleshooting](how-to/evpn-vtep-troubleshooting.md) | Diagnose the bidirectional VTEP dataplane. |
| [EVPN alpha-soak checklist](how-to/evpn-alpha-soak.md) | Historical: the VTEP confidence checklist from the gate-landing releases. |
| [Grafana and alerting](how-to/grafana.md) | Import dashboards and load Prometheus alert rules. |
| [Kernel dataplane runner](how-to/kernel-dataplane-runner.md) | Run the privileged Linux dataplane checks. |
| [Rerun the route-server matrix](how-to/rerun-ixp-matrix.md) | Reproduce the cross-daemon benchmark and report a different result. |
| [Fuzzing](how-to/fuzzing.md) | Build and run the parser fuzz targets. |
| [Add a configuration field](how-to/config-knob-contributor-guide.md) | Cover validation, reload, persistence, and documentation. |
| [Answer route questions from an AI agent](how-to/mcp-server.md) | Expose the explain surfaces to an MCP host, read-only. |
| [Scenario cookbook](cookbook/README.md) | Choose a complete deployment recipe. |
| [iBGP route reflector](cookbook/route-reflector.md) | Deploy a route reflector for an iBGP client fleet. |
| [L3VPN route reflector](cookbook/l3vpn-route-reflector.md) | Reflect VPN routes with RT-Constrain filtering. |
| [IXP route server](cookbook/route-server.md) | Configure members and policy by hand. |
| [IXP filter pipeline](cookbook/ixp-filter-pipeline.md) | Keep an ARouteServer configuration workflow. |
| [IXP Manager route server](cookbook/ixp-manager-route-server.md) | Provision from IXP Manager and manage activation. |
| [Route-server shadow pilot](cookbook/route-server-shadow-pilot.md) | Compare routes beside BIRD or OpenBGPD [without advertising to members](cookbook/route-server-shadow-pilot.md#zero-blast-radius-precisely). |
| [Route-server migration](cookbook/route-server-migration.md) | Plan a shadow trial, cutover, and rollback. |
| [MANRS IXP Action 1](cookbook/manrs-ixp-action1.md) | Map the requirements to configuration and verification. |
| [Controller and monitoring feed](cookbook/monitoring-feed.md) | Export BMP, live events, and MRT. |
| [EVPN fabric route reflector](cookbook/evpn-fabric-rr.md) | Reflect EVPN between leaves without setting up VXLAN on the reflector. |
| [Policy quickstart](cookbook/policy-quickstart.md) | Test and activate a typed routing policy. |
| [Backup route with conditional advertisement](cookbook/conditional-advertisement-backup.md) | Announce to a backup upstream only while the primary route is gone. |
| [SONiC sidecar](cookbook/sonic-sidecar.md) | Inject routes into a SONiC switch through its own FRR; tested on a virtual switch. |
| [Peer-flap triage](cookbook/peer-flap-triage.md) | Find and contain a recurring session failure. |
| [Route-reflector pair operations](cookbook/rr-pair-day2.md) | Maintain a redundant pair through routine changes. |
| [Paired route servers](cookbook/paired-route-servers.md) | Stage updates, compare output, and drain for maintenance. |
| [Activation manual recovery](cookbook/activation-manual-recovery.md) | Resolve an interrupted activation or lifecycle operation. |

## Reference

Look up commands, configuration, and compatibility boundaries.

| Page | Scope |
|------|-------|
| [rbgp commands](../crates/cli/README.md#commands) | CLI command groups, usage, and examples. |
| [Configuration](reference/configuration.md) | TOML fields and examples. |
| [Configuration schema](reference/rustbgpd.schema.json) | Machine-readable schema for editor integration. |
| [Reload matrix](reference/reload-matrix.md) | When each configuration change takes effect. |
| [RIB lifecycle](reference/rib-lifecycle.md) | What the RIB does at each stage of a session, per session shape, and what has been measured. |
| [Operations](reference/operations.md) | Reload semantics, metrics, failure modes, and audit events. |
| [Older neighbors](reference/older-neighbors.md) | Interop results for older BGP peer releases as route-server members and reflector clients. |
| [gRPC API](reference/api.md) | Services, RPCs, and request examples. |
| [gRPC authorization inventory](reference/grpc-method-inventory.md) | Method tiers and their authorization classification. |
| [gRPC inventory JSON](reference/grpc-method-inventory.json) | Machine-readable authorization inventory. |
| [gNMI and OpenConfig](reference/gnmi.md) | Supported telemetry paths and operations. |
| [Policy language](reference/rpol-language.md) | The typed routing-policy language and its tools. |
| [Rust libraries](reference/embedding.md) | Workspace crates and their embedding boundaries. |
| [Security posture](reference/security.md) | Management API protection and deployment tiers. |
| [Limitations](reference/limitations.md) | Current product boundaries and unsupported behavior. |
| [Known issues](reference/known-issues.md) | Known defects, workarounds, and operational caveats. |
| [Stability and compatibility](reference/stability.md) | Daemon, library, adapter, and authorization contracts. |
| [Narrow v1 contract](reference/v1-stable-contract.md) | The route-server, route-reflector, and scoped FlowSpec controller compatibility promise. |
| [Stable surface inventory](reference/v1-stable-surface.json) | Machine-readable inventory of the narrow v1 contract. |
| [Capability evidence](reference/capabilities.md) | Scoped capabilities linked to the dated interop evidence behind them. |
| [Format and version namespaces](reference/format-version-namespaces.md) | Independent versions for stored and exchanged formats. |
| [RFC implementation notes](reference/rfc-notes.md) | Protocol interpretations and deviations. |
| [ASPA conformance](reference/aspa-conformance.md) | Verification procedures and route-server scope. |
| [NOTIFICATION registry](reference/notification-registry.md) | Error code and subcode descriptions for session diagnostics. |
| [Path-attribute registry](reference/path-attribute-registry.md) | Implementation, propagation, and evidence by attribute. |
| [Familiar command map](../crates/cli/README.md#familiar-command-map) | Translate FRR and BIRD commands to the CLI. |

## Explanation

Understand the design and choose a deployment role.

| Page | Scope |
|------|-------|
| [Feature tour](explanation/feature-tour.md) | Capabilities behind the repository overview. |
| [Use cases](explanation/use-cases.md) | Deployment roles and their architecture. |
| [Architecture](explanation/architecture.md) | Workspace structure and subsystem boundaries. |
| [Design](explanation/design.md) | Constraints, tradeoffs, and protocol scope. |
| [Implementation comparison](explanation/comparison.md) | Capability and scope comparisons with other BGP daemons. |
| [GoBGP parity](explanation/gobgp-parity.md) | Detailed capability comparison against GoBGP v4.13.0. |
| [IXP evaluation](explanation/ixp-evaluation.md) | Assess route-server fit using configuration and evidence. |
| [EVPN reflector inventory proposal](explanation/evpn-rr-inventory-proposal.md) | Historical: how the scoped EVPN route-reflector v1 boundary was chosen. |

## Evidence

Inspect the receipts behind protocol, performance, and operational claims.

| Page | Scope |
|------|-------|
| [Receipts index](receipts.md) | Find the lab or measurement behind a claim. |
| [Operational proof](operational-proof.md) | Review the operational evidence across subsystems. |
| [Interoperability](interop.md) | Validation against real BGP peers and network operating systems. |
| [Benchmarks](benchmarks.md) | Microbenchmarks and their measured scope. |
| [Performance archive](perf/README.md) | Dated performance receipts and their supporting artifacts. |
| [v0.84.0 cross-daemon IXP matrix](perf/cross-daemon-v0840-2026-11.md) | Latest cross-daemon matrix (v0.84.0, measured 2026-11-22): rustbgpd v0.84.0 against BIRD 3.3.3 and OpenBGPD 9.3 on S1/S2/S3, two runs per daemon on one host, with the bands that moved against v0.80.x. |
| [v0.80.1 flap-storm addendum](perf/cross-daemon-v0801-s3-2026-10.md) | S3-only re-measurement at v0.80.1 (measured 2026-10-25): the member-flap withdraw p50 is 0.24–0.30 s again after the v0.80.0 regression, against the v0.80.0 queue's OpenBGPD 9.3 rows. |
| [v0.80.0 cross-daemon refresh](perf/cross-daemon-v0800-2026-10.md) | The latest IRR reload roots and the previous full matrix (v0.80.0, measured 2026-10-25): rustbgpd v0.80.0 against OpenBGPD 9.3 on the IXP matrix, with BIRD 3.3.3 added in the IRR reload roots, measured on one host, including an S3 withdraw regression from v0.75.0. |
| [v0.75.0 cross-daemon refresh](perf/cross-daemon-v0750-2026-10.md) | The previous cross-daemon measurement (v0.75.0, measured 2026-10-04 to 2026-10-05), with BIRD 3.3.2 in the IRR roots. |
| [Reload boundary measurement null result](perf/reload-boundary-attribution-2026-10.md) | Six-process receiver/publication method fails both stall-overhead bars; complete diagnostic evidence retained without production attribution. |
| [Reload observer-tail diagnostic](perf/reload-observer-tail-2026-10-06.md) | First-chunk release, admission, writer, and receiver timing with complete observer coverage and explicit probe limits. |
| [First UPDATE phase attribution](perf/first-update-phase-attribution-2026-10.md) | Measured 2026-10-06: 18 flap rounds at 700 peers; initial-table occupancy is the lead for the first-survivor delay. |
| [Initial-table reconciliation qualification](perf/initial-table-reconciliation-2026-10.md) | Measured 2026-10-06: first-survivor p50 improved 23.660 ms in ordinary S3; complete A/B evidence and withdrawal-tail limits. |
| [Join-cohort converged-rejoin qualification](perf/join-cohort-converged-rejoin-2026-10.md) | Measured 2026-10-10: 50 simultaneous GR-retained rejoins at 700 members finish in 0.282 s instead of 5.972 s (median slowest joiner); same-host A/B with readiness and survivor bars. |
| TCP unsent-threshold screens | Separate [64 KiB](perf/tcp-unsent-threshold-screen-2026-10.md) and [128 KiB](perf/tcp-unsent-threshold-128k-screen-2026-10.md) memory/completion screens and container sizing guidance. |
| [Current-source IRR comparison](perf/irr-reload-current-comparators-2026-10-06.md) | Measured 2026-10-06: unreleased `dcc9b6384`, BIRD 3.3.3 and OpenBGPD 9.3 at 320 members × 183,040 prefixes, 0% overlap; three roots and 36 reload rows. |
| [Soak archive](soaks/README.md) | Long-running test reports, acceptance gates, and receipt templates. |
| [Raw artifacts](artifacts/) | Preserved data supporting published findings. |

## Project

Follow development plans, contribution guidance, and release history.

| Page | Scope |
|------|-------|
| [Roadmap](project/roadmap.md) | Current development direction and remaining work. |
| [EVPN enablement](project/evpn-enablement.md) | Historical: the staged EVPN plan and its completion evidence. |
| [Release checklist](project/release-checklist.md) | Required checks for publishing a release. |
| [Contributing](../CONTRIBUTING.md) | Build, test, and submit a change. |
| [Support](../SUPPORT.md) | Get help and check platform support. |
| [Report a vulnerability](../SECURITY.md) | Report a security issue privately. |
| [Changelog](../CHANGELOG.md) | Unreleased changes and releases since 0.68.0; pending entries live in `changelog.d/`. |
| [Older releases](project/changelog/older-releases.md) | Archived release notes. |
| [Roadmap history](project/roadmap-history.md) | Completed development phases. |
| [Milestone history](project/milestones.md) | Archived build orders and exit criteria. |
| [Upstream findings](project/upstream-findings.md) | Dated observations from interoperability testing. |
| [Architecture decisions](adr/README.md) | Recorded decisions and their original context. |

## Document classes

**CURRENT** pages describe the maintained system; **REFERENCE** pages define a contract, specification, or reusable procedure such as a release checklist or acceptance gate (how-to guides and cookbooks are CURRENT unless their header marks them otherwise); **HISTORICAL** pages preserve a dated decision or observation.

Historical records retain their original scope. Archive indexes guide readers to individual receipts, decisions, and supporting artifacts.
