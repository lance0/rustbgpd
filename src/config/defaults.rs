//! Settings that a config file can leave out or write with their default value.

use std::borrow::Cow;

use super::{
    Config, DEFAULT_BMP_SYS_NAME, DEFAULT_DYNAMIC_NEIGHBOR_LIMIT, DEFAULT_ES_RECOVERY_DELAY_SECS,
    FibTableConfig, Global, GrpcMaxTierConfig, GrpcUdsListenerConfig,
};

/// Give `next` the running form if both mean the same.
fn keep<T: Copy + PartialEq>(next: &mut Option<T>, running: Option<T>, default: T) {
    if next.unwrap_or(default) == running.unwrap_or(default) {
        *next = running;
    }
}

/// A FIB table without `maximum_paths` installs one path, like `1`. The saved
/// ownership of kernel routes must treat both the same, as a reload does.
pub(crate) fn keep_fib_maximum_paths(next: &mut Option<u32>, running: Option<u32>) {
    keep(next, running, 1);
}

/// [`keep_running_form`] for `[[fib_tables]]`.
pub(crate) fn keep_fib_tables(next: &mut [FibTableConfig], running: &[FibTableConfig]) {
    for next in next {
        if let Some(prior) =
            (running.iter()).find(|t| t.table_id == next.table_id && t.vrf == next.vrf)
        {
            keep_fib_maximum_paths(&mut next.maximum_paths, prior.maximum_paths);
        }
    }
}

/// Keep an absent table and its empty spelling interchangeable. A nondefault
/// setting still counts, even before the first cache or collector is added.
pub(super) fn keep_empty_tables(next: &mut Cow<'_, Config>, prior: &Config) {
    if let Some(rpki) = next.rpki.as_ref().xor(prior.rpki.as_ref())
        && rpki.cache_servers.is_empty()
        && !rpki.local_revalidation
        && !rpki.rank_by_validation
        && rpki.max_records_per_cache() == rustbgpd_rpki::DEFAULT_MAX_CACHE_RECORDS as u64
        && rpki.max_records_total() == rustbgpd_rpki::DEFAULT_MAX_TOTAL_RECORDS as u64
    {
        next.to_mut().rpki.clone_from(&prior.rpki);
    }
    if let Some(bmp) = next.bmp.as_ref().xor(prior.bmp.as_ref())
        && bmp.collectors.is_empty()
        && bmp.sys_descr.is_empty()
        && (bmp.sys_name.is_empty() || bmp.sys_name == DEFAULT_BMP_SYS_NAME)
    {
        next.to_mut().bmp.clone_from(&prior.bmp);
    }
    if let Some(dialout) = next.gnmi_dialout.as_ref().xor(prior.gnmi_dialout.as_ref())
        && dialout.targets.is_empty()
    {
        next.to_mut().gnmi_dialout.clone_from(&prior.gnmi_dialout);
    }
}

/// `candidate`, with the running form of each setting that means the same in
/// both. A comparison then sees no change where a file only writes out a
/// default value, or leaves one out again.
///
/// A new optional setting with a fixed default belongs here. Neighbors and
/// peer groups do not: `NeighborComparison` resolves them.
pub(crate) fn keep_running_form<'a>(candidate: &'a Config, running: &Config) -> Cow<'a, Config> {
    let mut result = Cow::Borrowed(candidate);
    keep_empty_tables(&mut result, running);

    let mut global = candidate.global.clone();
    keep_global(&mut global, candidate, running);
    if global != candidate.global {
        result.to_mut().global = global;
    }
    if let (Some(next), Some(prior)) = (&candidate.rpki, &running.rpki) {
        let mut rpki = next.clone();
        if rpki.max_records_per_cache() == prior.max_records_per_cache() {
            rpki.max_records_per_cache = prior.max_records_per_cache;
        }
        if rpki.max_records_total() == prior.max_records_total() {
            rpki.max_records_total = prior.max_records_total;
        }
        if rpki != *next {
            result.to_mut().rpki = Some(rpki);
        }
    }
    if let (Some(next), Some(prior)) = (&candidate.bmp, &running.bmp) {
        // An empty name is sent as the default one.
        let sent = |name: &str| match name {
            "" => DEFAULT_BMP_SYS_NAME.to_string(),
            name => name.to_string(),
        };
        if next.sys_name != prior.sys_name && sent(&next.sys_name) == sent(&prior.sys_name) {
            let mut bmp = next.clone();
            bmp.sys_name.clone_from(&prior.sys_name);
            result.to_mut().bmp = Some(bmp);
        }
    }
    let mut segments = candidate.ethernet_segments.clone();
    for next in &mut segments {
        if let Some(prior) = (running.ethernet_segments.iter())
            .find(|prior| prior.esi == next.esi && prior.interface == next.interface)
        {
            keep(
                &mut next.recovery_delay_seconds,
                prior.recovery_delay_seconds,
                DEFAULT_ES_RECOVERY_DELAY_SECS,
            );
        }
    }
    if segments != candidate.ethernet_segments {
        result.to_mut().ethernet_segments = segments;
    }
    let mut tables = candidate.fib_tables.clone();
    keep_fib_tables(&mut tables, &running.fib_tables);
    if tables != candidate.fib_tables {
        result.to_mut().fib_tables = tables;
    }
    result
}

fn keep_global(global: &mut Global, candidate: &Config, running: &Config) {
    let prior = &running.global;
    keep(
        &mut global.dynamic_neighbor_limit,
        prior.dynamic_neighbor_limit,
        DEFAULT_DYNAMIC_NEIGHBOR_LIMIT,
    );
    keep(
        &mut global.fast_external_failover,
        prior.fast_external_failover,
        true,
    );

    let mut unnumbered = global.unnumbered.clone().unwrap_or_default();
    let prior_unnumbered = prior.unnumbered.clone().unwrap_or_default();
    keep(
        &mut unnumbered.router_advertisements,
        prior_unnumbered.router_advertisements,
        true,
    );
    keep(
        &mut unnumbered.ra_interval_secs,
        prior_unnumbered.ra_interval_secs,
        10,
    );
    if unnumbered == prior_unnumbered {
        global.unnumbered.clone_from(&prior.unnumbered);
    } else if global.unnumbered.is_some() {
        global.unnumbered = Some(unnumbered);
    }

    let (telemetry, prior) = (&mut global.telemetry, &prior.telemetry);
    let tier = GrpcMaxTierConfig::OperatorOnly;
    if let (Some(next), Some(prior)) = (&mut telemetry.grpc_tcp, &prior.grpc_tcp) {
        keep(&mut next.max_tier, prior.max_tier, tier);
    }
    if let (Some(next), Some(prior)) = (&mut telemetry.grpc_uds, &prior.grpc_uds) {
        keep(&mut next.max_tier, prior.max_tier, tier);
    }
    // Without the table, the daemon opens the default socket.
    let socket = |config: &Config| {
        let mut uds = (config.global.telemetry.grpc_uds.clone()).unwrap_or(GrpcUdsListenerConfig {
            enabled: true,
            path: None,
            mode: 0o600,
            max_tier: None,
            token_file: None,
            principal: None,
        });
        uds.max_tier.get_or_insert(tier);
        (uds.path).get_or_insert_with(|| config.default_grpc_uds_path().display().to_string());
        uds
    };
    if socket(candidate) == socket(running) {
        telemetry.grpc_uds.clone_from(&prior.grpc_uds);
    }
}
