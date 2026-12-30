//! Property test: the record budget matches the manager's held VRP + ASPA tables.
use super::*;
use crate::rtr_client::RecordBudget;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

const CUSTOMERS: [u32; 4] = [64_500, 64_501, 64_502, 64_503];
const PROVIDERS: [&[u32]; 3] = [&[64_510], &[64_511, 64_512], &[64_511, 64_512, 64_513]];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(self.0 >> 32).unwrap()
    }
    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }
}

fn vrp_pool() -> Vec<VrpEntry> {
    let v4 = |addr, prefix_len, max_len, origin_asn| VrpEntry {
        prefix: IpAddr::V4(addr),
        prefix_len,
        max_len,
        origin_asn,
    };
    vec![
        v4(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496),
        v4(Ipv4Addr::new(198, 51, 100, 0), 24, 24, 64_497),
        v4(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 64_498),
        v4(Ipv4Addr::new(203, 0, 113, 0), 25, 25, 64_498),
    ]
}

/// Records the manager actually holds in its per-cache tables.
fn held(mgr: &VrpManager) -> usize {
    let vrps: usize = mgr.server_tables.values().map(|t| t.entries.len()).sum();
    let aspas: usize = mgr
        .server_aspa_tables
        .values()
        .flat_map(|t| t.values())
        .map(|p| p.len().max(1))
        .sum();
    vrps + aspas
}

/// Random VRPs with a duplicate.
fn vrps(rng: &mut Rng, pool: &[VrpEntry]) -> Vec<VrpEntry> {
    let entry = pool[rng.below(pool.len())].clone();
    vec![entry.clone(), entry, pool[rng.below(pool.len())].clone()]
}

/// Random ASPA records, one replacing the previous provider set.
fn aspas(rng: &mut Rng) -> Vec<AspaRecord> {
    let customer = CUSTOMERS[rng.below(CUSTOMERS.len())];
    let first = rng.below(PROVIDERS.len());
    let second = (first + 1) % PROVIDERS.len();
    let other = if rng.below(2) == 0 {
        customer
    } else {
        CUSTOMERS[rng.below(CUSTOMERS.len())]
    };
    vec![
        AspaRecord {
            customer_asn: customer,
            provider_asns: PROVIDERS[first].to_vec(),
        },
        AspaRecord {
            customer_asn: other,
            provider_asns: PROVIDERS[second].to_vec(),
        },
    ]
}

fn aspa_charge(records: &[AspaRecord]) -> usize {
    records.iter().map(|r| r.provider_asns.len().max(1)).sum()
}

#[tokio::test(start_paused = true)]
async fn budget_matches_held_tables_over_random_histories() {
    let servers: Vec<SocketAddr> = (1..=3)
        .map(|last| format!("10.0.0.{last}:3323").parse().unwrap())
        .collect();
    let (attachment, _updates, _queries) = CacheInventoryAttachment::new(servers.iter().copied());
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = VrpManager::new(attachment, rib_tx);
    let budget = RecordBudget::new(1_000_000);
    let pool = vrp_pool();
    let unknown = VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65_001,
    };
    for seed in 1_u64..=4 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for step in 0..500 {
            let server = servers[rng.below(servers.len())];
            let expires_at = TokioInstant::now() + Duration::from_secs(3600);
            let update = match rng.below(12) {
                0..=3 => {
                    let entries = vrps(&mut rng, &pool);
                    let aspa_records = aspas(&mut rng);
                    let records = entries.len() + aspa_charge(&aspa_records);
                    EnhancedVrpUpdate::Full {
                        server,
                        entries,
                        aspa_records,
                        charge: Reservation::charged(&budget, records, 0),
                        version: 2,
                        session_id: 7,
                        serial: step,
                        accepted_at: Instant::now(),
                        expires_at,
                    }
                }
                4..=10 => {
                    let announced = vrps(&mut rng, &pool);
                    let withdrawn = vec![unknown.clone(), pool[rng.below(pool.len())].clone()];
                    let aspa_announced = aspas(&mut rng);
                    let aspa_withdrawn = vec![AspaRecord {
                        customer_asn: CUSTOMERS[rng.below(CUSTOMERS.len())],
                        provider_asns: Vec::new(),
                    }];
                    let records = announced.len() + aspa_charge(&aspa_announced);
                    let withdrawals = withdrawn.len() + aspa_withdrawn.len();
                    EnhancedVrpUpdate::Incremental {
                        server,
                        announced,
                        withdrawn,
                        aspa_announced,
                        aspa_withdrawn,
                        charge: Reservation::charged(&budget, records, withdrawals),
                        version: 2,
                        session_id: 7,
                        serial: step,
                        accepted_at: Instant::now(),
                        expires_at,
                    }
                }
                11 if rng.below(2) == 0 => EnhancedVrpUpdate::Disconnected {
                    server,
                    flush: true,
                },
                _ => EnhancedVrpUpdate::Expired { server },
            };
            mgr.handle_enhanced_update(update).await;
            while rib_rx.try_recv().is_ok() {}
            assert_eq!(
                budget.used(),
                held(&mgr),
                "seed {seed}, step {step}, server {server}"
            );
        }
    }
    drop(mgr);
    assert_eq!(budget.used(), 0);
}
