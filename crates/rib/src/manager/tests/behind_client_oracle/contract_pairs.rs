//! Differential export cases: one history per feature pair, compared with a
//! fresh session for the same client, policies and limits.
use super::*;
use crate::update::{ExplainAdvertisedRoute, ExplainDecision, ExportGateVerdict};
use rustbgpd_rpki::{AspaRecord, AspaTable, AspaTableUpdate, RpkiTableUpdate, VrpEntry, VrpTable};
use rustbgpd_wire::{AspaValidation, LlgrFamily};

/// A pair name: one letter per feature in the history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pair(&'static str);

impl Pair {
    fn has(self, feature: char) -> bool {
        self.0.contains(feature)
    }

    fn named(self, name: &str) -> bool {
        self.0 == name
    }

    /// Selection stays held until the source sends `End-of-RIB`.
    fn holding(self) -> bool {
        self.has('E')
    }

    pub(super) fn withholds_v4_eor(self, peer: usize, fam: Fam) -> bool {
        self.holding() && peer == 4 && fam == Fam::V4
    }
}

pub(super) fn configure(manager: RibManager, pair: Pair) -> RibManager {
    if !pair.holding() {
        return manager;
    }
    manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(300),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: id(4).into(),
            families: vec![Fam::V4.afi_safi()],
        }],
    })
}

fn llgr() -> Vec<LlgrFamily> {
    vec![LlgrFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: true,
        stale_time: 1200,
    }]
}

pub(super) fn add_session_options(pair: Pair, peer: usize, up: &mut RibUpdate) {
    match up {
        RibUpdate::PeerUp {
            negotiated_orf_recv,
            negotiated_llgr_families,
            add_path_send_families,
            ..
        } if peer == 0 => {
            if pair.has('O') {
                *negotiated_orf_recv = vec![Fam::V4.afi_safi()];
            }
            if pair.named("GV") {
                *negotiated_llgr_families = vec![Fam::V4.afi_safi()];
            }
            if pair.named("AB") {
                *add_path_send_families = add_path_limits([Fam::V4.afi_safi()], 2);
            }
        }
        RibUpdate::SetPeerGracefulRestartContext {
            peer_gr_helper,
            peer_gr_families,
            peer_restart_time,
            peer_llgr_families,
            local_llgr_stale_time,
            ..
        } if (peer == 4 && (pair.holding() || pair.has('G')))
            || (peer == 0 && pair.named("GV")) =>
        {
            *peer_gr_helper = true;
            *peer_gr_families = preserved([Fam::V4.afi_safi()]);
            *peer_restart_time = 20;
            if pair.has('G') {
                *peer_llgr_families = llgr();
                *local_llgr_stale_time = 1200;
            }
        }
        _ => {}
    }
}

pub(super) fn validation_policy(private: bool) -> PolicyChain {
    let mut roa = deny_statement(v4(1));
    roa.prefix = None;
    roa.match_rpki_validation = Some(RpkiValidation::Invalid);
    if private {
        roa.match_neighbor_set = Some(
            NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![asn(0)],
                peer_groups: vec![],
            }
            .into(),
        );
    }
    let mut aspa = deny_statement(v4(1));
    aspa.prefix = None;
    aspa.match_aspa_validation = Some(AspaValidation::Invalid);
    PolicyChain::new(vec![Policy {
        entries: vec![roa, aspa],
        default_action: PolicyAction::Permit,
    }])
}

fn config(pair: Pair) -> Config {
    let ordinary = Client {
        capacity: 256,
        rs: false,
        per_client_best: false,
        add_path: 0,
        enhanced: false,
        families: 1,
        withheld: false,
        orr: false,
        policy: 0,
        limit: 0,
        conditional: false,
        role: None,
    };
    let mut clients = [ordinary; CLIENTS];
    clients[0] = Client {
        rs: pair.has('C') || pair.has('B'),
        per_client_best: pair.has('B'),
        add_path: if pair.has('A') { 2 } else { 0 },
        families: if pair.has('T') {
            1 | 4 | 64
        } else if pair.named("AB") {
            3
        } else {
            1
        },
        policy: if pair.has('V') {
            if pair.has('B') { 91 } else { 90 }
        } else if pair.has('B') {
            5
        } else {
            0
        },
        limit: u8::from(pair.has('M')),
        ..ordinary
    };
    if pair.named("SV") {
        clients[1] = clients[0];
    }
    if pair.named("AB") {
        clients[3].families = 3;
    }
    Config {
        clients,
        ibgp: matches!(pair.0, "TO" | "TM" | "AT"),
        non_clients: 0,
        small_pages: false,
        proof_limit: None,
        paced_from: None,
        filler: false,
        sole_client: None,
        sole_again: false,
        credit: None,
        settle_ms: 0,
        contract: Some(pair),
        limited: super::limited::Setup::default(),
    }
}

fn epoch(h: &Harness, i: usize) -> u64 {
    h.sessions[i].as_ref().unwrap().session_id
}

fn held(h: &Harness) -> &Table {
    &h.sessions[0].as_ref().unwrap().held
}

fn count(h: &Harness, f: Fam) -> usize {
    held(h).keys().filter(|k| k.0 == f).count()
}

fn holds(h: &Harness, i: u8) -> bool {
    let prefix = Prefix::V4(v4(i)).to_string();
    held(h).keys().any(|k| k.0 == Fam::V4 && k.1 == prefix)
}

async fn quiet(h: &mut Harness) {
    h.settle().await.unwrap();
}

async fn announce(h: &mut Harness, src: usize, i: u8, hide: u8) {
    h.receive(
        src,
        Fam::V4,
        (i, 1),
        (if src == 4 { 3 } else { 1 }, hide),
        (0, 0),
    )
    .await;
}

async fn orf(h: &Harness, allowed: &[u8], when: WhenToRefresh) {
    let mut entries = vec![AddressPrefixOrf {
        action: OrfAction::RemoveAll,
        match_: OrfMatch::Permit,
        sequence: 0,
        min_len: 0,
        max_len: 0,
        prefix: None,
    }];
    entries.extend(allowed.iter().map(|&i| AddressPrefixOrf {
        action: OrfAction::Add,
        match_: OrfMatch::Permit,
        sequence: u32::from(i),
        min_len: 0,
        max_len: 0,
        prefix: Some(Prefix::V4(v4(i))),
    }));
    h.ask(|reply| RibUpdate::PeerOrfUpdate {
        session_id: epoch(h, 0),
        peer: id(0),
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when,
        groups: vec![entries],
        reply,
    })
    .await
    .unwrap();
}

async fn change_vrp(h: &Harness, i: u8, allow: usize) {
    let vrp = VrpEntry {
        prefix: IpAddr::V4(v4(i).addr),
        prefix_len: 24,
        max_len: 24,
        origin_asn: asn(allow),
    };
    h.send(RibUpdate::ValidationTables {
        update: RpkiTableUpdate::new(Arc::new(VrpTable::new(vec![vrp])), None).into(),
        admission: None,
    })
    .await;
}

async fn aspa_row(h: &Harness, i: u8) {
    let mut msg = update(&h.config, 4, epoch(h, 4), Fam::V4, &[(i, (3, 0))], &[]);
    let RibUpdate::RoutesReceived { announced, .. } = &mut msg else {
        unreachable!()
    };
    let row = &mut announced[0];
    row.aspa_context = crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
        neighbor_asn: Some(asn(4)),
        local_role: Some(rustbgpd_wire::BgpRole::Peer),
        first_as_check_exempt: false,
    });
    AttrSet::edit(&mut row.attributes, |attrs| {
        for a in attrs {
            if let PathAttribute::AsPath(path) = a {
                path.segments = vec![AsPathSegment::AsSequence(vec![asn(4), 65111])];
            }
        }
    });
    h.send(msg).await;
}

async fn change_aspa(h: &Harness) {
    let table = AspaTable::new(vec![AspaRecord {
        customer_asn: 65111,
        provider_asns: vec![65112],
    }]);
    h.send(RibUpdate::ValidationTables {
        update: AspaTableUpdate::new(Arc::new(table), None).into(),
        admission: None,
    })
    .await;
}

async fn probe(
    h: &Harness,
    prefix: Prefix,
    rd: Option<RouteDistinguisher>,
) -> ExplainAdvertisedRoute {
    h.ask(|reply| RibUpdate::ExplainAdvertisedRoute {
        peer: id(0),
        prefix,
        rd,
        labeled: false,
        source: None,
        reply,
    })
    .await
    .unwrap()
}

async fn unicast(h: &Harness, i: u8) -> ExplainAdvertisedRoute {
    probe(h, Prefix::V4(v4(i)), None).await
}

fn reason(x: &ExplainAdvertisedRoute, code: &str) {
    assert_eq!(x.decision, ExplainDecision::Deny, "{x:?}");
    assert!(
        x.gates
            .iter()
            .any(|g| g.verdict == ExportGateVerdict::Stop && g.code == code),
        "{x:?}"
    );
}

async fn vpn(h: &Harness, i: u8, yes: bool) {
    let rd = make_vpn_rib_route(addr(4), i, 101, 100)
        .nlri
        .route_distinguisher;
    let x = probe(
        h,
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, i, 0), 24)),
        Some(rd),
    )
    .await;
    if yes {
        assert_eq!(x.decision, ExplainDecision::Advertise);
        assert_eq!(x.route_peer, Some(id(4)));
    } else {
        reason(&x, "rt_membership_miss");
    }
}

async fn interest(h: &mut Harness, new: u8, old: u8) {
    h.receive(0, Fam::Rtc, (new, 1), (1, 0), (old, u8::from(old != 0)))
        .await;
}

async fn fresh(h: &mut Harness, pair: Pair, filter: &[u8]) {
    quiet(h).await;
    let before = held(h).clone();
    assert!(h.sessions[0].as_ref().unwrap().unreplaced.is_empty());
    h.down(0).await;
    h.sync().await;
    h.up(0).await;
    if pair.has('O') {
        orf(h, filter, WhenToRefresh::Immediate).await;
    }
    quiet(h).await;
    let name = pair.0;
    assert_eq!(
        paths(&before),
        paths(held(h)),
        "{name} after settling vs a fresh session"
    );
}

async fn gr(h: &mut Harness) {
    let session_id = h.sessions[4].take().unwrap().session_id;
    h.send(RibUpdate::PeerGracefulRestart {
        peer: id(4),
        session_id,
        restart_time: 20,
        stale_routes_time: 20,
        gr_families: vec![Fam::V4.afi_safi()],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: llgr(),
        llgr_stale_time: 1200,
    })
    .await;
    quiet(h).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "one pair history from registration through fresh-session comparison"
)]
async fn exercise(pair: Pair) {
    let mut h = Box::pin(Harness::new(config(pair))).await;
    let mut filter: &[u8] = &[];
    if pair.has('O') {
        orf(&h, &[1, 2, 3], WhenToRefresh::Immediate).await;
    }
    if !pair.holding() {
        quiet(&mut h).await;
    }
    if pair.has('T') {
        h.receive(4, Fam::Vpn, (1, 1), (1, 0), (0, 0)).await;
        h.receive(4, Fam::Vpn, (2, 1), (2, 0), (0, 0)).await;
        interest(&mut h, 1, 0).await;
        quiet(&mut h).await;
        assert_eq!(count(&h, Fam::Vpn), 1);
        vpn(&h, 1, true).await;
        vpn(&h, 2, false).await;
    }
    announce(&mut h, 4, 1, 0).await;
    if pair.has('B') {
        announce(&mut h, 5, 1, 0).await;
    }
    if !pair.has('M') && (pair.has('G') || pair.has('V') || pair.has('C')) {
        announce(&mut h, 5, 3, 0).await;
    }
    if pair.named("GV") || pair.named("OV") {
        aspa_row(&h, 2).await;
    }
    if !pair.holding() {
        quiet(&mut h).await;
        // A limit admits one of the eligible prefixes, so add the second later.
        let name = pair.0;
        assert!(
            count(&h, Fam::V4) > 0,
            "{name} needs a real initial advertisement"
        );
    }
    if pair.has('M') {
        announce(&mut h, 5, 2, 0).await;
        quiet(&mut h).await;
        reason(&unicast(&h, 2).await, "outbound_prefix_limit_reached");
        if pair.named("TM") {
            h.receive(4, Fam::V4, (0, 0), (0, 0), (1, 1)).await;
        }
    }
    if pair.has('T') {
        interest(&mut h, 2, 1).await;
    }
    if pair.has('G') {
        gr(&mut h).await;
    }
    if pair.has('O') {
        filter = match pair.0 {
            "OC" => &[1, 3],
            "OV" => &[2, 3],
            "OP" => &[1, 2],
            _ => &[2],
        };
        if !pair.has('M') && !pair.named("OV") {
            announce(&mut h, 5, 2, 0).await;
        }
        orf(&h, filter, WhenToRefresh::Defer).await;
    }
    match pair.0 {
        "OC" | "TC" | "CM" | "CE" => {
            announce(&mut h, 4, 1, 1).await;
        }
        "CV" => {
            announce(&mut h, 5, 3, 1).await;
            change_vrp(&h, 1, 5).await;
            announce(&mut h, 5, 2, 0).await;
        }
        "TV" | "MV" | "BV" | "EV" | "SV" => {
            change_vrp(&h, 1, 5).await;
        }
        "OV" => change_aspa(&h).await,
        "GV" => {
            assert!(holds(&h, 2), "GV needs the route the change refuses");
            change_aspa(&h).await;
            quiet(&mut h).await;
            // The LLGR step stages the routes of this source again, which
            // would hide a change that reached no client.
            assert!(!holds(&h, 2), "GV after the ASPA change alone");
        }
        "TB" => {
            h.receive(4, Fam::V4, (0, 0), (0, 0), (1, 1)).await;
        }
        "OP" => {
            h.apply(&Op::Reload(2)).await.unwrap();
            announce(&mut h, 4, 3, 0).await;
        }
        "CG" => {
            announce(&mut h, 5, 3, 1).await;
            announce(&mut h, 5, 2, 0).await;
        }
        "AT" => {
            announce(&mut h, 5, 1, 0).await;
        }
        "TO" | "TM" => (),
        _ => unreachable!(),
    }
    if pair.holding() {
        h.sync().await;
        h.sessions[0].as_mut().unwrap().read(None).unwrap();
        assert_eq!(count(&h, Fam::V4), 0, "ordinary prefixes before source EOR");
        h.send(RibUpdate::EndOfRib {
            peer: id(4),
            session_id: epoch(&h, 4),
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .await;
    }
    if pair.has('O') {
        h.apply(&Op::RouteRefresh(0, Fam::V4)).await.unwrap();
    }
    if pair.has('G') {
        h.sync().await;
        tokio::time::advance(Duration::from_secs(25)).await;
    }
    quiet(&mut h).await;
    let x = unicast(&h, 1).await;
    let y = unicast(&h, 2).await;
    let z = unicast(&h, 3).await;
    if pair.has('T') {
        vpn(&h, 1, false).await;
        vpn(&h, 2, true).await;
        assert_eq!(count(&h, Fam::Vpn), 1);
    }
    if pair.named("SV") {
        let group = h
            .ask(|reply| RibUpdate::QueryPeerUpdateGroup { peer: id(1), reply })
            .await;
        let group_id = x.update_group_id.unwrap();
        assert_eq!(format!("group:{group_id}"), group);
        assert_eq!(held(&h), &h.sessions[1].as_ref().unwrap().held);
    }
    fresh(&mut h, pair, filter).await;
    match pair.0 {
        "TC" | "CE" | "CM" | "OC" => {
            reason(&x, "rs_control_suppressed");
            if pair.0 == "OC" {
                reason(&y, "orf_filtered");
            }
        }
        "OV" => {
            reason(&x, "orf_filtered");
            reason(&y, "policy_denied");
            assert!(y.deny_validation.iter().any(|s| s == "aspa_invalid"));
        }
        "CV" | "TV" | "EV" | "MV" | "SV" => {
            reason(&x, "policy_denied");
            assert!(x.deny_validation.iter().any(|s| s == "rpki_invalid"));
            if pair.0 == "CV" {
                reason(&z, "rs_control_suppressed");
            }
        }
        "GV" => {
            reason(&y, "policy_denied");
            assert!(y.deny_validation.iter().any(|s| s == "aspa_invalid"));
            assert_eq!(x.decision, ExplainDecision::Advertise);
        }
        "CG" => {
            reason(&x, "llgr_stale_suppressed");
            reason(&z, "rs_control_suppressed");
        }
        "TB" | "BV" => {
            assert_eq!(x.route_peer, Some(id(5)));
            assert_eq!(x.decision, ExplainDecision::Advertise);
            assert!(x.update_group_id.is_none());
        }
        "TO" => {
            reason(&x, "orf_filtered");
            assert_eq!(y.decision, ExplainDecision::Advertise);
        }
        "TM" => {
            assert_eq!(x.decision, ExplainDecision::NoBestRoute);
            assert_eq!(y.decision, ExplainDecision::Advertise);
        }
        "OP" => {
            reason(&y, "policy_denied");
            reason(&z, "orf_filtered");
        }
        "AT" => {
            assert_eq!(x.add_path_send_max, 2);
            assert_eq!(count(&h, Fam::V4), 2);
        }
        _ => unreachable!(),
    }
    for (i, why) in [(1, x), (2, y), (3, z)] {
        let have = holds(&h, i);
        let name = pair.0;
        assert_eq!(
            why.decision == ExplainDecision::Advertise,
            have,
            "{name} {i}"
        );
    }
    drop(h.tx);
    h.actor.await.unwrap();
}

macro_rules! pair {
    ($name:ident, $pair:literal) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            Box::pin(exercise(Pair($pair))).await;
        }
    };
}

pair!(validation_change_with_route_server_control, "CV");
pair!(orf_block_with_route_server_control, "OC");
pair!(orf_block_with_validation_change, "OV");
pair!(rt_constrain_swap_with_route_server_control, "TC");
pair!(rt_constrain_swap_with_validation_change, "TV");
pair!(private_best_with_validation_change, "BV");
pair!(route_server_control_with_llgr, "CG");
pair!(route_server_control_with_prefix_limit, "CM");
pair!(prefix_limit_with_validation_change, "MV");
pair!(rt_constrain_swap_with_private_best, "TB");
pair!(rt_constrain_swap_with_orf, "TO");
pair!(route_server_control_with_selection_hold, "CE");
pair!(llgr_with_validation_change, "GV");
pair!(rt_constrain_swap_with_prefix_limit, "TM");
pair!(orf_with_policy_reload, "OP");
pair!(add_path_with_rt_constrain, "AT");
pair!(selection_hold_with_validation_change, "EV");
pair!(shared_group_with_validation_change, "SV");

#[tokio::test(start_paused = true)]
async fn split_add_path_and_private_best() {
    let pair = Pair("AB");
    let mut h = Box::pin(Harness::new(config(pair))).await;
    quiet(&mut h).await;
    for f in [Fam::V4, Fam::V6] {
        for (src, pref, hide) in [(4, 3, 1), (5, 2, 0), (3, 1, 0)] {
            h.receive(src, f, (1, 1), (pref, hide), (0, 0)).await;
        }
    }
    quiet(&mut h).await;
    assert_eq!(count(&h, Fam::V4), 2);
    assert_eq!(count(&h, Fam::V6), 1);
    let v6x = probe(&h, v6(1), None).await;
    assert_eq!(v6x.route_peer, Some(id(5)));
    assert_eq!(v6x.path_id, 0);
    let v4x = unicast(&h, 1).await;
    assert_eq!(v4x.add_path_send_max, 2);
    fresh(&mut h, pair, &[]).await;
    for src in [5, 3] {
        for f in [Fam::V4, Fam::V6] {
            h.receive(src, f, (0, 0), (0, 0), (1, 1)).await;
        }
        quiet(&mut h).await;
        let x = probe(&h, v6(1), None).await;
        if src == 5 {
            assert_eq!(x.route_peer, Some(id(3)));
            assert_eq!(x.path_id, 0);
        } else {
            assert_eq!(x.decision, ExplainDecision::Deny);
        }
        for f in [Fam::V4, Fam::V6] {
            assert_eq!(count(&h, f), usize::from(src == 5));
        }
        fresh(&mut h, pair, &[]).await;
    }
    drop(h.tx);
    h.actor.await.unwrap();
}
