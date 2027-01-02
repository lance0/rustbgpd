//! Reloads that add or remove a plain VRF on the sequential route.

use super::*;

const BLUE: &str = "\n[[vrfs]]\nname = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = 1001\n\
                    \n[[fib_tables]]\nname = \"blue\"\nvrf = \"blue\"\nmetric = 200\n\
                    families = [\"ipv4_unicast\"]\n";
const BLUE_NEIGHBOR: &str =
    "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nvrf = \"blue\"\n";

fn load(name: &str, parts: &[&str]) -> Config {
    load_config_from_toml(name, &format!("{}{}", baseline_toml(), parts.concat()))
}

fn plan(baseline: &Config, desired: &Config) -> SighupReloadPlan {
    SighupReloadPlan {
        running_cluster_id: None,
        baseline_runtime: baseline.clone(),
        desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
        honor_redrive: HonorRedrive::default(),
    }
}

/// The next reload starts from the runtime configuration, so this has to hold
/// the kernel table of an added VRF and none of a removed one.
#[tokio::test]
async fn a_sequential_reload_moves_a_vrf_with_its_kernel_table() {
    let group = "\n[peer_groups.ranges]\nhold_time = 30\n";
    let range = "\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"ranges\"\n\
                 remote_asn = 65100\n";
    let without = load("vrf-without", &[group]);
    let with = load("vrf-with", &[group, BLUE]);
    for (current, desired) in [
        (&without, load("vrf-added", &[group, range, BLUE])),
        (&with, load("vrf-removed", &[group, range])),
    ] {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let outcome = reload_config_with_tcp_ao_recorded(
            plan(current, &desired),
            None,
            None,
            &peer_tx,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await;
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("the reload was refused");
        };
        let rows = |config: &Config| (config.vrfs.clone(), config.fib_tables.clone());
        assert_eq!(rows(&authority.runtime), rows(&desired));
        authority.runtime.validate_structure().unwrap();
    }
}

/// A reload that stops before it reaches the neighbors of a VRF it removes
/// keeps the VRF with them.
#[tokio::test]
async fn a_reload_that_stops_early_keeps_the_vrf_of_a_running_neighbor() {
    let edited = |secret: &str, limit: u32, parts: &[&str]| {
        let base = baseline_toml().replace(
            "hold_time = 90",
            &format!(
                "hold_time = 90\nmd5_password = \"{secret}\"\n\
                 max_prefixes_out_ipv4_unicast = {limit}"
            ),
        );
        load_config_from_toml("vrf-stop", &format!("{base}{}", parts.concat()))
    };
    let current = edited("old-secret", 1000, &[BLUE_NEIGHBOR, BLUE]);
    let desired = edited("new-secret", 10, &[]);
    let (peer_tx, _peer_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let rib = tokio::spawn(refuse_prefix_limits(rib_rx, "prefix_limit.prepare", false));
    let (accept_tx, _accept_rx) = mpsc::channel(1);
    let listener = rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
        .await
        .unwrap();
    let handle = listener.tcp_ao_rotation_handle();
    let _listener = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(listener.run()));
    let outcome = reload_config_with_tcp_ao_recorded(
        plan(&current, &desired),
        None,
        None,
        &peer_tx,
        None,
        Some(&rib_tx),
        None,
        None,
        Some(&handle),
        None,
        None,
    )
    .await;
    rib.await.unwrap();
    let SighupReloadOutcome::Acknowledged(authority) = outcome else {
        panic!("a refused step must leave a known partial state, not stop the daemon");
    };
    assert_eq!(authority.runtime.vrfs, current.vrfs);
    assert_eq!(authority.runtime.fib_tables, current.fib_tables);
    authority.runtime.validate_structure().unwrap();
}
