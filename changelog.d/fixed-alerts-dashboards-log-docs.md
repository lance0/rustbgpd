### Fixed

- Seeded zero baselines for the counters behind `BgpEventStreamLagged`,
  `BmpSourceDrops`, `BmpLocRibSourceDrops`, `BmpCollectorDrops`,
  `BmpControlEventDrops`, `BgpPolicyEvalErrors`,
  `BgpBlackholeDiscardAdmissionLimited`, `BgpSessionFlapping`, and
  `BgpPolicyTransitionActorPollExceededReadinessBudget` so each alert sees the
  first event on a fresh daemon, neighbor, collector, or watcher.
- Emitted the `SIGHUP settled with an authoritative partial runtime receipt`
  warning during graceful shutdown drain when an in-flight sequential reload
  completes with a known-partial receipt.
- Updated Prometheus alerts, Grafana dashboards, and log troubleshooting docs:
  `BgpSessionFlapping` rounds its 15-minute estimate so five flaps do not page,
  `BgpPolicyTransitionActorPollExceededReadinessBudget` requires at least `0.5`
  to avoid fast-poll extrapolation false positives, Adj-RIB Overview panels are
  renamed from prefixes to paths, multi-instance Overview legends include
  `{{instance}}`, EVPN zero-valued binary counts display `0` instead of no
  data, and log docs match actual emitted lines and timing.
