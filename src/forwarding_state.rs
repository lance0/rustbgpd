//! Local dataplane responsibility and uncertain effects for outgoing GR/LLGR.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use rustbgpd_api::runtime_config_settlement::OWNED_SETTLEMENT_BUDGET;
use rustbgpd_transport::LocalForwardingState;
use rustbgpd_wire::{Afi, Safi};
use tokio::sync::watch;

use crate::config::{AcceptedConfigSnapshot, Config, FibTableConfig, ResolvedNeighbor};

/// How long after our shutdown a neighbor keeps our routes, by our settings:
/// the Restart Time plus the Long-Lived Stale Time (RFC 9494 §4.2).
pub(crate) fn gr_retention_secs(restart_time: u16, llgr_stale_time: u32) -> u64 {
    u64::from(restart_time) + u64::from(llgr_stale_time)
}

/// The neighbors that take part in a planned restart: every Graceful Restart
/// neighbor, addressed or interface-only. The selection-deferral roster, the
/// End-of-RIB grace windows, the interface-only Restart State eligibility and
/// the restart window are all derived from this one filter.
pub(crate) fn planned_restart_neighbors<'a>(
    neighbors: impl IntoIterator<Item = &'a ResolvedNeighbor>,
) -> impl Iterator<Item = &'a rustbgpd_transport::TransportConfig> {
    neighbors
        .into_iter()
        .map(|neighbor| &neighbor.transport_config)
        .filter(|transport| transport.peer.graceful_restart)
}

pub(crate) fn max_resolved_gr_seconds(
    neighbors: &[ResolvedNeighbor],
    seconds: fn(u16, u32) -> u64,
) -> Option<u64> {
    planned_restart_neighbors(neighbors)
        .map(|transport| {
            seconds(
                transport.peer.gr_restart_time,
                transport.peer.llgr_stale_time,
            )
        })
        .filter(|seconds| *seconds > 0)
        .max()
}

/// The longest retention at the neighbors that the peer manager learns of by
/// their first session: dynamic and interface-only ones. None is in a VRF.
pub(crate) fn unseen_retention(config: &Config) -> Duration {
    // A config in force has resolved before.
    let interface_only = (config.interface_only_resolved_for_comparison()).unwrap_or_default();
    let dynamic = config
        .dynamic_neighbors
        .iter()
        .filter_map(|range| config.peer_groups.get(&range.peer_group))
        .filter(|group| group.graceful_restart.unwrap_or(true))
        .map(|group| {
            gr_retention_secs(
                group.gr_restart_time.unwrap_or(120),
                group.llgr_stale_time.unwrap_or(0),
            )
        })
        .max();
    Duration::from_secs(
        dynamic
            .max(max_resolved_gr_seconds(&interface_only, gr_retention_secs))
            .unwrap_or(0),
    )
}

pub(crate) fn fib_families(tables: &[FibTableConfig]) -> Vec<(Afi, Safi)> {
    let mut families = Vec::new();
    for (name, afi) in [("ipv4_unicast", Afi::Ipv4), ("ipv6_unicast", Afi::Ipv6)] {
        if tables
            .iter()
            .any(|table| table.families.iter().any(|family| family == name))
        {
            families.push((afi, Safi::Unicast));
        }
    }
    families
}

pub(crate) fn configured_kernel_families(config: &Config) -> Vec<(Afi, Safi)> {
    let mut families = fib_families(&config.global_fib_tables());
    if config.global.honor_blackhole && config.global.install_blackhole_discard {
        families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    }
    if !config.evpn_instances.is_empty() || !config.evpn_ip_vrfs.is_empty() {
        families.push((Afi::L2Vpn, Safi::Evpn));
    }
    if config.srv6_vrfs().next().is_some() {
        families.extend(VPN_FAMILIES);
    }
    families
}

const VPN_FAMILIES: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];

/// Longer than a removal takes. A config change that is not settled within its
/// budget ends the daemon. The EVPN originators withdraw their routes on their
/// own after it, and get 10 minutes more.
const REMOVAL_TIME: Duration = OWNED_SETTLEMENT_BUDGET.saturating_add(Duration::from_mins(10));

/// One snapshot of committed responsibility and possible unconfirmed effects.
#[derive(Debug)]
struct Roles {
    /// Until when a neighbor may hold routes whose forwarding this run ended.
    lost: [Option<Instant>; 4],
    srv6_edge: bool,
    committed: [bool; 3],
    potential: [bool; 3],
    evpn_uncertain: bool,
}

/// The FIB worker can discover withdrawals after peer startup on a dual-stack
/// installer. Record them before it can drain the ownership file. The wait for
/// the disk is bounded: the callers run at startup and in the FIB task.
pub(crate) trait RecoveryWriter: std::fmt::Debug + Send + Sync {
    fn record(&self, families: [bool; 4], until: Instant);
}

#[derive(Debug)]
pub(crate) struct RestartLoss {
    /// Empty until the files are read. Every family counts as lost until then:
    /// only the files know how long a neighbor may hold the old routes.
    pub(crate) inherited: Arc<OnceLock<[Option<Instant>; 4]>>,
    pub(crate) until: Instant,
    pub(crate) writer: Box<dyn RecoveryWriter>,
}

/// The config in force, whose text can hold secrets.
struct Accepted(watch::Receiver<Arc<AcceptedConfigSnapshot>>);

impl std::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Accepted(..)")
    }
}

/// OPEN emission never takes config-transaction or EVPN planning locks.
///
/// Lock-poison contract: every `roles` critical section is straight-line
/// field updates plus a lock-free fence read, so a writer cannot panic
/// part-way through and a poisoned lock never holds a partial snapshot.
/// Poison adds no uncertainty of its own and is recovered with `into_inner`;
/// [`EvpnAttempt`]'s destructor runs during unwinding and must not panic
/// again. The settlement fence owns conservative output: each runtime writer
/// runs in, or answers, a registered owner, and a panic there drops the
/// owner's executor guard (`executor_lost`) or its awaited reply
/// (`acknowledgement_lost`). Fenced readers add possible effects, fenced
/// writers only widen them, and the fence ends in the exit-70 fail-stop, so
/// process restart is the only reinitialization boundary. A critical section
/// that can panic voids this argument.
#[derive(Debug)]
pub(crate) struct ForwardingState {
    blackhole: bool,
    restart: Option<RestartLoss>,
    /// The longest time in seconds that an OPEN of this run let a neighbor keep
    /// our routes, or the first OPEN of an added neighbor will. The config can
    /// have shorter timers by now.
    advertised: AtomicU64,
    /// For the neighbors that no session made known yet. A VRF has none: its
    /// neighbors all count in `advertised` from when they are added.
    accepted: Option<Accepted>,
    // IPv4 unicast, IPv6 unicast, EVPN. Both capabilities use one snapshot.
    roles: RwLock<Roles>,
    settlement: Option<rustbgpd_api::runtime_config_settlement::RuntimeConfigSettlementWatchdog>,
}

impl ForwardingState {
    pub(crate) fn new(config: &Config) -> Self {
        let kernel = configured_kernel_families(config);
        Self {
            blackhole: config.global.honor_blackhole && config.global.install_blackhole_discard,
            restart: None,
            advertised: AtomicU64::new(0),
            accepted: None,
            roles: RwLock::new(Roles {
                lost: [None; 4],
                srv6_edge: config.srv6_vrfs().next().is_some(),
                committed: [
                    kernel.contains(&(Afi::Ipv4, Safi::Unicast)),
                    kernel.contains(&(Afi::Ipv6, Safi::Unicast)),
                    kernel.contains(&(Afi::L2Vpn, Safi::Evpn)),
                ],
                potential: [false; 3],
                evpn_uncertain: false,
            }),
            settlement: None,
        }
    }

    /// The state of one VRF, whose kernel tables are fixed until a restart.
    pub(crate) fn for_vrf(kernel: &[(Afi, Safi)]) -> Self {
        Self {
            blackhole: false,
            restart: None,
            advertised: AtomicU64::new(0),
            accepted: None,
            roles: RwLock::new(Roles {
                lost: [None; 4],
                srv6_edge: false,
                committed: [
                    kernel.contains(&(Afi::Ipv4, Safi::Unicast)),
                    kernel.contains(&(Afi::Ipv6, Safi::Unicast)),
                    false,
                ],
                potential: [false; 3],
                evpn_uncertain: false,
            }),
            settlement: None,
        }
    }

    pub(crate) fn covers_both_unicast_families(&self) -> bool {
        let roles = self
            .roles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        roles.committed[0] && roles.committed[1]
    }

    pub(crate) fn record_fib_recovery(&self, withdrawing: [bool; 2]) {
        self.record_recovery([withdrawing[0], withdrawing[1], false, false]);
    }

    pub(crate) fn with_restart_loss(mut self, restart: RestartLoss) -> Self {
        self.restart = Some(restart);
        self
    }

    pub(crate) fn record_recovery(&self, families: [bool; 4]) {
        // Only tests have no store: there a loss has no end.
        let until = self.restart.as_ref().map_or_else(
            || Instant::now() + Duration::from_secs(u32::MAX.into()),
            |restart| restart.until,
        );
        self.record_loss(families, until);
    }

    /// The last table, instance or VRF of these families goes while the daemon
    /// runs. A neighbor that is down then misses the withdrawals. The owner of
    /// the kernel routes calls this before it removes anything, so that a crash
    /// can't hide the loss. It waits for the disk, at most for its time limit,
    /// and the role ends only after that. A session can still start or end
    /// during the removal, so the loss counts the timers of every neighbor
    /// that the config has in this table, and lasts longer by [`REMOVAL_TIME`].
    pub(crate) async fn record_removal(self: &Arc<Self>, gone: [bool; 4]) {
        let had = self.shutdown_families();
        let lost: [bool; 4] = std::array::from_fn(|i| gone[i] && had[i]);
        if !lost.contains(&true) {
            return;
        }
        let mut until = Instant::now();
        let accepted = self.accepted.as_ref().map(|rx| Arc::clone(&rx.0.borrow()));
        let retention = accepted
            .map_or(Duration::ZERO, |a| unseen_retention(a.config_ref()))
            .max(self.advertised_retention());
        if !retention.is_zero() {
            until += retention + REMOVAL_TIME;
        }
        // A neighbor that is down since before this start counts from there.
        if let Some(restart) = &self.restart {
            until = until.max(restart.until);
        }
        let state = Arc::clone(self);
        // Off this worker: it syncs files.
        let _ = tokio::task::spawn_blocking(move || state.record_loss(lost, until)).await;
    }

    /// The FIB actor withdraws all routes outside `tables` next. Discard routes
    /// need no table and stay.
    pub(crate) async fn record_fib_removal(self: &Arc<Self>, tables: &[FibTableConfig]) {
        let fib = fib_families(tables);
        let gone = |afi| !self.blackhole && !fib.contains(&(afi, Safi::Unicast));
        self.record_removal([gone(Afi::Ipv4), gone(Afi::Ipv6), false, false])
            .await;
    }

    pub(crate) fn advertised_retention(&self) -> Duration {
        Duration::from_secs(self.advertised.load(Ordering::Relaxed))
    }

    fn record_loss(&self, families: [bool; 4], until: Instant) {
        if !families.contains(&true) {
            return;
        }
        // First in memory: an OPEN during a slow write must not claim the family.
        let mut roles = self
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (end, _) in roles
            .lost
            .iter_mut()
            .zip(families)
            .filter(|(_, lost)| *lost)
        {
            *end = (*end).max(Some(until));
        }
        drop(roles);
        if let Some(restart) = &self.restart {
            restart.writer.record(families, until);
        }
    }

    pub(crate) fn with_accepted(
        mut self,
        accepted: Option<watch::Receiver<Arc<AcceptedConfigSnapshot>>>,
    ) -> Self {
        self.accepted = accepted.map(Accepted);
        self
    }

    pub(crate) fn with_settlement(
        mut self,
        settlement: rustbgpd_api::runtime_config_settlement::RuntimeConfigSettlementWatchdog,
    ) -> Self {
        self.settlement = Some(settlement);
        self
    }

    /// A VRF is configured for `SRv6`, or its routes and SIDs are not gone yet.
    /// Both callers hold the watch channel of the plan, so a removal that ends
    /// late can't clear the mark of a VRF added after it.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_srv6(&self, edge: bool) {
        self.roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .srv6_edge = edge;
    }

    fn fenced(&self) -> bool {
        self.settlement
            .as_ref()
            .is_some_and(|watchdog| watchdog.owner_fence_reason().is_some())
    }

    /// Record possible effects before the shared FIB actor touches the kernel.
    /// Compensation accumulates in the same union until authority is proved.
    pub(crate) fn record_fib_attempt(&self, tables: &[FibTableConfig]) {
        let fib = fib_families(tables);
        let mut roles = self
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (index, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            roles.potential[index] = roles.potential[index]
                || roles.committed[index]
                || fib.contains(&(afi, Safi::Unicast));
        }
    }

    pub(crate) fn publish_fib(&self, tables: &[FibTableConfig]) {
        let fib = fib_families(tables);
        let mut roles = self
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Publication linearizes at this terminal read under the write lock.
        // A later OPEN cannot observe a partially cleared snapshot. If already
        // fenced, even a late acknowledgement cannot erase possible effects.
        let fenced = self.fenced();
        for (index, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            if fenced {
                roles.potential[index] = roles.potential[index] || roles.committed[index];
            } else {
                roles.potential[index] = false;
            }
            roles.committed[index] = self.blackhole || fib.contains(&(afi, Safi::Unicast));
        }
    }

    pub(crate) fn publish_evpn(&self, installs: bool) {
        let mut roles = self
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.fenced() {
            roles.potential[2] = roles.potential[2] || roles.committed[2];
        } else {
            roles.potential[2] = false;
            roles.evpn_uncertain = false;
        }
        roles.committed[2] = installs;
    }

    pub(crate) fn begin_evpn_attempt(&self, installs: bool) -> EvpnAttempt<'_> {
        let mut roles = self
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prior_potential = roles.potential[2];
        roles.potential[2] = roles.potential[2] || roles.committed[2] || installs;
        EvpnAttempt {
            state: self,
            prior_potential,
            settled: false,
        }
    }

    /// Neighbors may keep our routes for an hour, and `log` gets each recorded loss.
    #[cfg(test)]
    pub(crate) fn with_loss_log(self, log: LossLog) -> Self {
        self.advertise_retention(Duration::from_hours(1));
        self.with_restart_loss(RestartLoss {
            inherited: Arc::new(OnceLock::from([None; 4])),
            until: Instant::now(),
            writer: Box::new(log),
        })
    }

    /// Fault hook: panic while holding the roles write lock.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn panic_holding_roles_for_test(&self) {
        let _roles = self.roles.write();
        panic!("injected panic inside the forwarding roles critical section");
    }

    #[cfg(all(test, debug_assertions))]
    pub(crate) fn roles_poisoned_for_test(&self) -> bool {
        self.roles.is_poisoned()
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct LossLog(pub(crate) Arc<std::sync::Mutex<Vec<[bool; 4]>>>);

#[cfg(test)]
impl RecoveryWriter for LossLog {
    fn record(&self, families: [bool; 4], _: Instant) {
        self.0.lock().unwrap().push(families);
    }
}

/// Failed converge or executor loss must retain possible EVPN kernel effects.
/// The existing apply lock serializes attempts; no-op/validation never arm one.
pub(crate) struct EvpnAttempt<'a> {
    state: &'a ForwardingState,
    prior_potential: bool,
    settled: bool,
}

impl EvpnAttempt<'_> {
    pub(crate) fn reject_no_effect(mut self) {
        let mut roles = self
            .state
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.state.fenced() {
            roles.potential[2] = self.prior_potential;
        }
        self.settled = true;
    }

    /// Called only after acknowledged convergence and committed publication.
    pub(crate) fn finish(mut self) {
        self.settled = true;
    }
}

impl Drop for EvpnAttempt<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.state
                .roles
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .evpn_uncertain = true;
        }
    }
}

impl ForwardingState {
    // Never renew an inherited loss just because this process stops too.
    pub(crate) fn shutdown_families(&self) -> [bool; 4] {
        self.snapshot(None)
    }

    fn snapshot(&self, now: Option<Instant>) -> [bool; 4] {
        let roles = self
            .roles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The terminal read while holding the role lock is this OPEN's
        // linearization point relative to publication and fence transitions.
        let fenced = self.fenced();
        let mut kernel = roles.committed;
        for (index, installs) in kernel.iter_mut().enumerate() {
            if fenced || (index == 2 && roles.evpn_uncertain) {
                *installs |= roles.potential[index];
            }
        }
        let mut result = [kernel[0], kernel[1], kernel[2], roles.srv6_edge];
        let lost = roles.lost;
        drop(roles);
        if let Some(now) = now {
            let inherited = match &self.restart {
                None => [None; 4],
                Some(restart) => match restart.inherited.get() {
                    Some(inherited) => *inherited,
                    None => return [true; 4],
                },
            };
            for (i, flag) in result.iter_mut().enumerate() {
                *flag |= lost[i].max(inherited[i]).is_some_and(|end| now < end);
            }
        }
        result
    }
}

impl LocalForwardingState for ForwardingState {
    fn kernel_families(&self) -> Vec<(Afi, Safi)> {
        let [v4, v6, evpn, srv6_edge] = self.snapshot(Some(Instant::now()));
        [
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::L2Vpn, Safi::Evpn),
        ]
        .into_iter()
        .zip([v4, v6, evpn])
        .filter_map(|(family, installs)| installs.then_some(family))
        .chain(VPN_FAMILIES.into_iter().filter(|_| srv6_edge))
        .collect()
    }

    fn advertise_retention(&self, retention: Duration) {
        self.advertised
            .fetch_max(retention.as_secs(), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_losses_expire_without_clearing_committed_roles() {
        #[derive(Debug)]
        struct Writer;
        impl RecoveryWriter for Writer {
            fn record(&self, families: [bool; 4], _: Instant) {
                assert_eq!(families, [false, true, false, false]);
            }
        }
        let before = Instant::now();
        let end = before + Duration::from_millis(1);
        let state = ForwardingState::new(&config("")).with_restart_loss(RestartLoss {
            inherited: Arc::new(OnceLock::from([Some(end), None, None, Some(end)])),
            until: end,
            writer: Box::new(Writer),
        });
        state.record_fib_recovery([false, true]);
        state.publish_evpn(true);
        assert_eq!(state.snapshot(Some(before)), [true; 4]);
        assert_eq!(state.snapshot(Some(end)), [false, false, true, false]);
    }

    #[test]
    fn an_open_during_the_write_of_a_recovery_does_not_claim_the_family() {
        use std::sync::{Mutex, mpsc};
        #[derive(Debug)]
        struct Slow(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>);
        impl RecoveryWriter for Slow {
            fn record(&self, _: [bool; 4], _: Instant) {
                self.0.send(()).unwrap();
                let _ = self.1.lock().unwrap().recv();
            }
        }
        let (writes, writing) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let state = Arc::new(
            ForwardingState::new(&config("")).with_restart_loss(RestartLoss {
                inherited: Arc::new(OnceLock::from([None; 4])),
                until: Instant::now() + Duration::from_mins(2),
                writer: Box::new(Slow(writes, Mutex::new(released))),
            }),
        );
        let recovering = Arc::clone(&state);
        let task = std::thread::spawn(move || recovering.record_fib_recovery([false, true]));
        writing.recv().unwrap();
        let during = state.kernel_families();
        drop(release);
        task.join().unwrap();
        assert_eq!(during, [(Afi::Ipv6, Safi::Unicast)]);
    }

    fn config(extra: &str) -> Config {
        toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n{extra}\n[global.telemetry]\nlog_format = \"json\""
        ))
        .unwrap()
    }

    /// A session that ends late in the removal keeps the routes from then on.
    #[tokio::test]
    async fn a_loss_at_run_time_outlasts_the_removal() {
        let evpn = [false, false, true, false];
        for retention in [Duration::ZERO, Duration::from_mins(2)] {
            let state = Arc::new(ForwardingState::new(&config("")));
            state.publish_evpn(true);
            state.advertise_retention(retention);
            let start = Instant::now();
            state.record_removal(evpn).await;
            let end = Instant::now();
            state.publish_evpn(false);
            let lost = |at: Instant| state.snapshot(Some(at))[2];
            if retention.is_zero() {
                assert!(!lost(end), "no neighbor was told to keep a route");
            } else {
                // As long as a config change may take, and the withdrawals
                // that go on after it.
                let removal = OWNED_SETTLEMENT_BUDGET + Duration::from_mins(9);
                assert!(lost(start + retention + removal));
                assert!(!lost(end + retention + REMOVAL_TIME));
            }
        }
    }

    /// No neighbor has sent an OPEN yet. The first one can come and go while
    /// the routes are removed. A neighbor in a VRF never gets these routes.
    #[tokio::test]
    async fn a_loss_at_run_time_counts_neighbors_without_a_session() {
        let config = config(
            "[peer_groups.g]\ngraceful_restart=true\ngr_restart_time=120\nllgr_stale_time=3600\n[[dynamic_neighbors]]\nprefix='192.0.2.0/24'\npeer_group='g'\nremote_asn=65002\n[[vrfs]]\nname='blue'\ndevice='blue0'\ntable_id=1001\n[[neighbors]]\naddress='198.51.100.1'\nremote_asn=65003\nvrf='blue'\nllgr_stale_time=86400",
        );
        let (_tx, accepted) =
            watch::channel(AcceptedConfigSnapshot::from_config_for_test(config.clone()));
        let state = Arc::new(ForwardingState::new(&config).with_accepted(Some(accepted)));
        state.publish_evpn(true);
        let start = Instant::now();
        state.record_removal([false, false, true, false]).await;
        let end = Instant::now();
        state.publish_evpn(false);
        let lost = |at: Instant| state.snapshot(Some(at))[2];
        assert!(lost(start + Duration::from_mins(62)));
        assert!(!lost(end + Duration::from_mins(62) + REMOVAL_TIME));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_marks_accumulate_across_families_and_publication() {
        let state = ForwardingState::new(&config(""));
        state.record_fib_recovery([true, false]);
        state.set_srv6(true);
        state.record_fib_recovery([false, true]);
        state.publish_fib(&[]);
        state.publish_evpn(false);
        assert_eq!(
            state.kernel_families(),
            [
                (Afi::Ipv4, Safi::Unicast),
                (Afi::Ipv6, Safi::Unicast),
                VPN_FAMILIES[0],
                VPN_FAMILIES[1]
            ]
        );
    }

    #[test]
    fn local_sid_forwarding_is_not_preserved_across_restart() {
        let config =
            config("[[vrfs]]\nname=\"red\"\ndevice=\"red\"\ntable_id=10\nlocator=\"main\"");
        let state = ForwardingState::new(&config);
        assert_eq!(configured_kernel_families(&config), VPN_FAMILIES);
        state.publish_fib(&[]);
        state.publish_evpn(false);
        assert_eq!(state.kernel_families(), VPN_FAMILIES);
    }

    #[test]
    fn forwarding_state_blackhole_requires_both_flags_and_stays_startup_pinned() {
        for honor in [false, true] {
            for install in [false, true] {
                let config = config(&format!(
                    "honor_blackhole = {honor}\ninstall_blackhole_discard = {install}"
                ));
                let state = ForwardingState::new(&config);
                assert_eq!(
                    state.kernel_families().len(),
                    if honor && install { 2 } else { 0 }
                );
                let mut staged = config.clone();
                staged.global.honor_blackhole = !honor;
                staged.global.install_blackhole_discard = !install;
                state.publish_fib(&staged.fib_tables);
                assert_eq!(state.kernel_families(), configured_kernel_families(&config));
            }
        }
    }

    #[test]
    fn forwarding_state_evpn_l2_or_l3_is_family_specific() {
        for section in [
            "[[evpn_instances]]\nvni = 100\nrd = \"65001:100\"\nroute_targets = [\"65001:100\"]\nlocal_vtep_ip = \"10.0.0.1\"",
            "[[evpn_ip_vrfs]]\nname = \"blue\"\nvni = 5000\nrd = \"65001:5000\"\nroute_targets = [\"65001:5000\"]\nlocal_vtep_ip = \"10.0.0.1\"\nrouter_mac = \"02:00:00:00:00:01\"\nvrf_device = \"vrf-blue\"\nl3vxlan_device = \"vni5000\"\ntable_id = 5000",
        ] {
            let config = config(section);
            assert_eq!(
                configured_kernel_families(&config),
                vec![(Afi::L2Vpn, Safi::Evpn)]
            );
        }
    }

    #[test]
    fn forwarding_state_mixed_commit_removal_keeps_other_role() {
        let state = ForwardingState::new(&config(""));
        state.publish_evpn(true);
        let mut table = crate::test_support::basic_fib_table("v6", 1001);
        table.families = vec!["ipv6_unicast".into()];
        state.publish_fib(&[table]);
        assert_eq!(
            state.kernel_families(),
            vec![(Afi::Ipv6, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)]
        );
        state.publish_evpn(false);
        assert_eq!(state.kernel_families(), vec![(Afi::Ipv6, Safi::Unicast)]);
        state.publish_evpn(true);
        state.publish_fib(&[]);
        assert_eq!(state.kernel_families(), vec![(Afi::L2Vpn, Safi::Evpn)]);
    }
}
