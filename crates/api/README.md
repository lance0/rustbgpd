# rustbgpd-api

gRPC API server for rustbgpd, built on tonic.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).

## Services

| Service | Scope |
|---------|-------|
| **GlobalService** | Read daemon identity and bootstrap config |
| **ConfigService** | Diff, plan and apply (unary and streaming), confirm, abort, and inspect runtime config transactions; effective-config view, bounded config history, and rollback |
| **NeighborService** | Dynamic peer CRUD, state queries (`ListNeighbors`, optionally paged), enable/disable, session reset (`ResetNeighbor`), inbound soft reset, single-peer outbound refresh, experimental BMP outbound replay (`ReplayOutbound`), dynamic-neighbor range CRUD (optionally paged `ListDynamicNeighbors` / `AddDynamicNeighbor` / `DeleteDynamicNeighbor`), and the RFC 8326 graceful-shutdown toggle (`SetGracefulShutdown`) |
| **PolicyService** | Named policy CRUD, neighbor-set CRUD, global/per-neighbor chain assignment, import-policy explain (`ExplainImportPolicy`), rejected-route listing (`ListRejectedRoutes`, optionally paged), pre-policy route listing (`ListPrePolicyRoutes`), live-RIB dry-run (`TestPolicy`), installed-vs-candidate export/import comparison (`ComparePolicy`), per-term hit counters (`GetPolicyStats`), installed conditional-advertisement state (`ListConditionalAdvertisements`), and bounded invalid-validation disposition posture (`GetValidationPolicyPosture`) |
| **PeerGroupService** | Peer-group CRUD (`ListPeerGroups` is optionally paged), neighbor-to-group assignment |
| **RibService** | Received/best/advertised unicast route queries with shared typed validation and exact AS-path-membership filters, advertised-route and best-path explain, best-path lookup, route-event history, EVPN best and bounded per-peer received/advertised route queries plus EVPN explain, FlowSpec listings, bounded VPN, labeled-unicast, RTC, and BGP-LS (RFC 9552) route queries (`ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes`, `ListBgpLsRibRoutes`), bounded ORR topology reads (`ListOrrTopologyNodes` / `ListOrrTopologyLinks`) and ORR status, BLACKHOLE discard status, and FIB route status and FIB table management; all unary — live route deltas stream through `EventService.WatchEvents` |
| **BfdService** | BFD session queries (RFC 5880/5881/5882/5883) |
| **RpkiService** | Bounded origin validation, paged effective VRP table listing, ASPA provider/path diagnostics, and configured RTR-cache accepted-epoch inventory |
| **EventService** | Live event stream (`WatchEvents`) and recent in-memory session/policy/EVPN history |
| **InjectionService** | Inject/withdraw unicast, FlowSpec, and EVPN routes; owner-scoped leased injection (`AddLeasedPath` / `AddLeasedFlowSpec` / `RenewLease` / `ListInjectionLeases` / `ListLeasedKeys`); guarded FlowSpec mutations under a mutation window (`IssueMutationWindow` / `AddGuardedFlowSpec` / `DeleteGuardedFlowSpec` / `RenewGuardedLease`); the controller replay-complete signal for the End-of-RIB grace window (`MarkReplayComplete`); and per-peer export-disposition reads |
| **ControlService** | Health, handler liveness (`CheckLiveness`), metrics, shutdown, planned-restart preparation (`PrepareRestart`), MRT trigger |
| **EvpnService** | EVPN runtime, instance, next-hop, Ethernet Segment, IP-VRF, and managed-netdev reads; duplicate-MAC quarantine list and clear; Ethernet Segment drain; and the operator-only `ApplyEvpnRuntime` |
| **VrfService** | Read-only alpha VRF status (`ListVrfs`) |
| **gnmi.gNMI** | OpenConfig gNMI: read-only telemetry (Capabilities/Get/Subscribe) plus a transaction-backed Set subset |

The crate also provides the device-initiated
`gnmi_dialout::DialoutManager`, which publishes configured gNMI subscriptions
to external collectors and reports per-target connection state through
`gnmi_dialout_connected{target}`.

See [docs/reference/api.md](../../docs/reference/api.md) for the full RPC reference and examples.

## Proto

Protocol buffer definitions live under [proto/](../../proto/):
`rustbgpd.proto` defines the thirteen native services,
`rustbgpd_dialout.proto` defines the gNMI dial-out publish stream, and the
vendored OpenConfig `gnmi.proto` / `gnmi_ext.proto` define the gNMI service,
messages, and extensions. Code generation runs from `build.rs`.

## License

MIT OR Apache-2.0
