#![no_main]
//! Run the real RTR client and VRP manager against a scripted cache.
//!
//! The cache keeps its own database and encodes its PDUs here, from RFC 8210
//! section 5 and draft-ietf-sidrops-8210bis, so neither the expected tables
//! nor the bytes come from the code under test. The input chooses database
//! changes and what the cache answers to each query: a correct response, a
//! Cache Reset, a broken or cut response, an Error Report, silence, or
//! arbitrary PDUs. After every answer the published tables must equal the
//! database at the last End of Data that the client had to accept, and they
//! must be gone once its expire interval has passed. Time is virtual.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rustbgpd_rpki::{
    AspaRecord, AspaTable, CacheInventoryAttachment, CacheQueryHandle, RecordBudget, RtrClient,
    RtrClientConfig, ValidationTableUpdate, VrpEntry, VrpManager, VrpTable,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

const RECORD_LIMIT: usize = 1_000_000;
/// RFC 8210 section 6: the largest expire interval.
const MAX_EXPIRE: u32 = 172_800;
/// With a paused clock, this sleep ends only when every task is idle.
const SETTLE: Duration = Duration::from_millis(5);
const REFRESH: [u32; 4] = [1, 60, 3_600, u32::MAX];
const RETRY: [u32; 4] = [600, 900, 7_200, u32::MAX];
const EXPIRE: [u32; 8] = [2, 600, 601, 3_600, 7_200, 86_400, MAX_EXPIRE, u32::MAX];

type Vrp = (IpAddr, u8, u8, u32);

#[derive(Clone, Default)]
struct Database {
    vrps: BTreeSet<Vrp>,
    aspas: BTreeMap<u32, BTreeSet<u32>>,
}

impl Database {
    /// Add, change or remove the record that the four bytes name.
    fn change(&mut self, [kind, a, b, c]: [u8; 4]) {
        let (prefix, len, max_len) = match kind % 3 {
            0 => {
                let len = c % 33;
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                let address = Ipv4Addr::from(u32::from_be_bytes([a, b, a, b]) & mask);
                (address.into(), len, len + (kind / 3) % (33 - len))
            }
            1 => {
                let len = c % 129;
                let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                let address = u128::from(u16::from_be_bytes([a, b])) * (u128::MAX / 0xffff);
                let address = Ipv6Addr::from(address & mask);
                (address.into(), len, len + (kind / 3) % (129 - len))
            }
            _ => {
                // Keep generated customers distinct from the AS 0 sentinel.
                let customer = u32::from(a) + 1;
                if c & 1 == 0 {
                    self.aspas.remove(&customer);
                } else {
                    // AS 0 may only stand alone (8210bis section 5.12).
                    let providers = (0..8).filter(|bit| b & (1 << bit) != 0);
                    let mut providers: BTreeSet<u32> = providers.map(|bit| 64_500 + bit).collect();
                    if providers.is_empty() {
                        providers.insert(0);
                    }
                    self.aspas.insert(customer, providers);
                }
                return;
            }
        };
        let vrp = (prefix, len, max_len, 64_500 + u32::from(kind >> 6));
        if !self.vrps.remove(&vrp) {
            self.vrps.insert(vrp);
        }
    }

    fn vrp_table(&self) -> VrpTable {
        let entry = |&(prefix, prefix_len, max_len, origin_asn): &Vrp| VrpEntry {
            prefix,
            prefix_len,
            max_len,
            origin_asn,
        };
        VrpTable::new(self.vrps.iter().map(entry).collect())
    }

    fn aspa_table(&self) -> AspaTable {
        let record = |(&customer_asn, providers): (&u32, &BTreeSet<u32>)| AspaRecord {
            customer_asn,
            provider_asns: providers.iter().copied().collect(),
        };
        AspaTable::new(self.aspas.iter().map(record).collect())
    }
}

/// One PDU. `word` is the session ID, error code or flags field.
fn pdu(version: u8, kind: u8, word: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![version, kind];
    out.extend(word.to_be_bytes());
    out.extend((8 + body.len() as u32).to_be_bytes());
    out.extend(body);
    out
}

fn vrp_pdu(version: u8, announce: bool, &(prefix, len, max_len, asn): &Vrp) -> Vec<u8> {
    let mut body = vec![u8::from(announce), len, max_len, 0];
    let kind = match prefix {
        IpAddr::V4(address) => {
            body.extend(address.octets());
            4
        }
        IpAddr::V6(address) => {
            body.extend(address.octets());
            6
        }
    };
    body.extend(asn.to_be_bytes());
    pdu(version, kind, 0, &body)
}

fn aspa_pdu(customer: u32, providers: Option<&BTreeSet<u32>>) -> Vec<u8> {
    let words = std::iter::once(&customer).chain(providers.into_iter().flatten());
    let body: Vec<u8> = words.flat_map(|asn| asn.to_be_bytes()).collect();
    pdu(2, 11, u16::from(providers.is_some()) << 8, &body)
}

/// The records that turn `base` into `target`.
fn records(version: u8, base: &Database, target: &Database) -> Vec<Vec<u8>> {
    let withdrawn = base.vrps.difference(&target.vrps);
    let announced = target.vrps.difference(&base.vrps);
    let mut out: Vec<_> = withdrawn
        .map(|vrp| vrp_pdu(version, false, vrp))
        .chain(announced.map(|vrp| vrp_pdu(version, true, vrp)))
        .collect();
    if version == 2 {
        let changed = target.aspas.iter();
        let changed = changed.filter(|&(customer, now)| base.aspas.get(customer) != Some(now));
        out.extend(changed.map(|(customer, providers)| aspa_pdu(*customer, Some(providers))));
        let gone = base.aspas.keys();
        let gone = gone.filter(|customer| !target.aspas.contains_key(customer));
        out.extend(gone.map(|customer| aspa_pdu(*customer, None)));
    }
    out
}

/// What the client holds after the last End of Data it had to accept.
struct Held {
    version: u8,
    session: u16,
    serial: u32,
    data: Database,
    deadline: Instant,
}

struct Cache<'a> {
    script: &'a [u8],
    data: Database,
    session: u16,
    serial: u32,
    held: Option<Held>,
    /// The cache reported a fatal error, so the client may drop its data.
    may_flush: bool,
    /// An incremental update was bad and nothing was accepted since, so the
    /// client must not ask for the same update again.
    refused: bool,
    queries: CacheQueryHandle,
    budget: Arc<RecordBudget>,
    table_rx: mpsc::Receiver<ValidationTableUpdate>,
    vrps: Arc<VrpTable>,
    aspas: Arc<AspaTable>,
}

impl Cache<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.script.split_first_chunk()?;
        self.script = rest;
        Some(*head)
    }

    /// Compare what the manager publishes with what the client must hold.
    async fn check(&mut self) {
        tokio::time::sleep(SETTLE).await;
        while let Ok(update) = self.table_rx.try_recv() {
            if let Some(vrps) = update.vrps {
                self.vrps = vrps.table;
            }
            if let Some(aspas) = update.aspas {
                self.aspas = aspas.table;
            }
        }
        let list = self.queries.list().await.expect("the manager runs");
        let now = Instant::now();
        if let Some(accepted) = &list.rows[0].accepted {
            let held = self.held.as_ref().expect("no End of Data was acceptable");
            assert!(now < held.deadline + SETTLE, "data outlived its expiry");
            assert_eq!(
                (
                    accepted.protocol_version,
                    accepted.session_id,
                    accepted.serial
                ),
                (Some(held.version), Some(held.session), Some(held.serial)),
                "accepted epoch"
            );
        } else {
            assert_eq!(self.budget.used(), 0, "record budget leaked");
            if let Some(held) = self.held.take() {
                assert!(
                    self.may_flush || now >= held.deadline,
                    "validated data left before its expiry"
                );
            }
        }
        let empty = Database::default();
        let expected = self.held.as_ref().map_or(&empty, |held| &held.data);
        assert_eq!(*self.vrps, expected.vrp_table(), "published VRPs");
        assert_eq!(*self.aspas, expected.aspa_table(), "published ASPAs");
    }

    /// Answer the queries of one connection. `None` ends the script.
    async fn serve(&mut self, stream: &mut UnixStream) -> Option<()> {
        loop {
            let mut header = [0; 8];
            if stream.read_exact(&mut header).await.is_err() {
                return Some(());
            }
            let [version, kind, s0, s1, length @ ..] = header;
            assert!(matches!(version, 1 | 2), "router sent version {version}");
            let query = match (kind, u32::from_be_bytes(length)) {
                (1, 12) => {
                    let serial = stream.read_u32().await.expect("whole Serial Query");
                    Some((u16::from_be_bytes([s0, s1]), serial))
                }
                (2, 8) => None,
                // The router reports an error before it drops the session.
                (10, _) => return Some(()),
                other => panic!("router sent PDU type and length {other:?}"),
            };
            if let Some((session, serial)) = query {
                let held = self.held.as_ref().expect("Serial Query without data");
                assert_eq!(
                    (version, session, serial),
                    (held.version, held.session, held.serial),
                    "a Serial Query names the accepted epoch"
                );
                assert!(!self.refused, "asked for a refused update again");
            }
            self.check().await;
            // An answer must not race the expiry of the held data.
            let soon = Instant::now() + 4 * SETTLE;
            if self.held.as_ref().is_some_and(|held| held.deadline < soon) {
                return Some(());
            }

            let [op, arg] = self.take()?;
            match op % 16 {
                0 => {
                    let _ = stream.write_all(&pdu(version, 8, 0, &[])).await;
                    self.check().await;
                    continue;
                }
                1 => return Some(()),
                2 => {
                    let code = u16::from(arg % 16);
                    // 8210bis section 12: No Data Available, Unsupported
                    // Version, Transport Failure and Cache Restart leave the
                    // held data valid.
                    self.may_flush |= !matches!(code, 2 | 4 | 10 | 12);
                    let report = pdu(1 + (arg >> 4) % 2, 10, code, &[0; 8]);
                    let _ = stream.write_all(&report).await;
                    self.check().await;
                    return Some(());
                }
                // Silence: the client gives up at its own deadline.
                3 => {
                    let _ = stream.read_u8().await;
                    return Some(());
                }
                4 => {
                    // The model cannot follow arbitrary PDUs.
                    self.held = None;
                    let mut bytes = pdu(version, 3, self.session, &[]);
                    bytes.extend(std::mem::take(&mut self.script));
                    let _ = stream.write_all(&bytes).await;
                    return None;
                }
                5 => self.session = self.session.wrapping_add(1),
                _ => {}
            }

            // A Serial Query names the accepted epoch, so its data is the only
            // earlier snapshot that a delta can start from.
            let base = match query {
                Some((session, _)) if session == self.session => {
                    self.held.as_ref().map(|held| held.data.clone())
                }
                _ => None,
            };
            if query.is_some() && base.is_none() {
                let _ = stream.write_all(&pdu(version, 8, 0, &[])).await;
                self.check().await;
                continue;
            }
            if arg % 8 > 0 {
                self.serial = self.serial.wrapping_add(1);
                for _ in 0..arg % 8 {
                    let change = self.take()?;
                    self.data.change(change);
                }
            }

            let [shape, timers, cut] = self.take()?;
            let mut pdus = records(version, &base.unwrap_or_default(), &self.data);
            // Records come in any order. A cache may send a Serial Notify at
            // any time, and Router Keys, which the client has no use for.
            if shape & 1 != 0 {
                pdus.push(pdu(version, 0, self.session, &self.serial.to_be_bytes()));
            }
            if shape & 2 != 0 {
                let key = [&[0; 24][..], &[0x30, 0]].concat();
                pdus.push(pdu(version, 9, 0x100, &key));
            }
            let count = pdus.len().max(1);
            pdus.rotate_left(usize::from(cut) % count);
            // A PDU of unknown type spoils the whole response.
            let spoiled = op % 16 == 9;
            if spoiled {
                pdus.push(pdu(version, 99, 0, &[]));
                self.refused |= query.is_some();
            }
            let mut bytes = pdu(version, 3, self.session, &[]);
            bytes.extend(pdus.concat());

            // A broken End of Data names another session or an older serial.
            let wrong_session = op % 16 == 6;
            let regressed = query.filter(|_| op % 16 == 7);
            let end_session = self.session ^ u16::from(wrong_session);
            let serial = regressed.map_or(self.serial, |(_, serial)| serial.wrapping_sub(1));
            let expire = EXPIRE[usize::from(timers >> 4) % 8];
            let end = [
                serial,
                REFRESH[usize::from(timers % 4)],
                RETRY[usize::from((timers >> 2) % 4)],
                expire,
            ];
            let end = end.map(u32::to_be_bytes).concat();
            bytes.extend(pdu(version, 7, end_session, &end));

            let truncated = op % 16 == 8;
            let accepted = !truncated && !wrong_session && !spoiled && regressed.is_none();
            if truncated {
                bytes.truncate(usize::from(cut) * bytes.len() / 256);
            } else if accepted {
                let mut data = self.data.clone();
                if version == 1 {
                    data.aspas.clear();
                }
                let expire = Duration::from_secs(expire.min(MAX_EXPIRE).into());
                self.held = Some(Held {
                    version,
                    session: self.session,
                    serial,
                    data,
                    deadline: Instant::now() + expire,
                });
                self.may_flush = false;
                self.refused = false;
            }
            // Two writes split the stream inside a PDU.
            let (first, second) = bytes.split_at(usize::from(cut).min(bytes.len()));
            let _ = stream.write_all(first).await;
            tokio::task::yield_now().await;
            let _ = stream.write_all(second).await;
            if truncated {
                return Some(());
            }
            self.check().await;
            let mut idle = Vec::new();
            let mut conflict = false;
            if shape & 4 != 0 {
                let session = self.session ^ u16::from(shape & 8 != 0);
                idle.extend(pdu(version, 0, session, &self.serial.to_be_bytes()));
            }
            // A Serial Notify within the response has already brought the next
            // query forward, and these PDUs would answer it.
            if accepted && shape & 1 == 0 {
                if shape & 16 != 0 {
                    // The serial is void, so only a Reset Query may follow.
                    idle.extend(pdu(version, 8, 0, &[]));
                    self.refused = true;
                }
                if shape & 32 != 0 {
                    // Ignored for the accepted session. Another session ID
                    // makes the data invalid (RFC 8210 section 5.1), unless a
                    // Cache Reset has already ended that session.
                    let session = self.session ^ u16::from(shape & 64 != 0);
                    conflict = shape & (16 | 64) == 64;
                    idle.extend(if shape & 128 != 0 {
                        pdu(version, 3, session, &[])
                    } else {
                        pdu(version, 7, session, &end)
                    });
                }
            }
            let _ = stream.write_all(&idle).await;
            if conflict {
                self.may_flush = true;
                self.check().await;
                assert!(self.held.is_none(), "kept data of a conflicting session");
            }
        }
    }
}

async fn run(script: &[u8]) {
    let server = SocketAddr::from(([192, 0, 2, 1], 323));
    let (attachment, handle, queries) = CacheInventoryAttachment::new([server]);
    let (table_tx, table_rx) = mpsc::channel(1_024);
    let manager = VrpManager::new(attachment, table_tx);
    let manager = tokio::spawn(manager.run());
    let budget = RecordBudget::new(RECORD_LIMIT);
    let config = RtrClientConfig::new(server);
    // A local socket pair stands in for TCP: no ports and no network delay.
    let (dial_tx, mut dialed) = mpsc::unbounded_channel();
    let client = RtrClient::new(config, handle)
        .with_record_limits(RECORD_LIMIT, Arc::clone(&budget))
        .with_dialer(move |_| {
            let dial_tx = dial_tx.clone();
            async move {
                let (client, cache) = StdUnixStream::pair()?;
                client.set_nonblocking(true)?;
                cache.set_nonblocking(true)?;
                dial_tx
                    .send(UnixStream::from_std(cache)?)
                    .map_err(|_| std::io::ErrorKind::ConnectionRefused)?;
                TcpStream::from_std(OwnedFd::from(client).into())
            }
        });
    let client = tokio::spawn(client.run());

    let mut cache = Cache {
        script,
        data: Database::default(),
        session: 7,
        serial: u32::MAX - 1,
        held: None,
        may_flush: false,
        refused: false,
        queries,
        budget,
        table_rx,
        vrps: Arc::new(Database::default().vrp_table()),
        aspas: Arc::new(Database::default().aspa_table()),
    };
    while let Some(mut stream) = dialed.recv().await {
        if cache.serve(&mut stream).await.is_none() {
            break;
        }
    }

    // The cache is gone: held data stays until it expires, and no longer.
    drop(dialed);
    tokio::time::sleep(SETTLE).await;
    if let Some(deadline) = cache.held.as_ref().map(|held| held.deadline) {
        tokio::time::sleep_until(deadline - Duration::from_millis(500)).await;
        cache.check().await;
        tokio::time::sleep_until(deadline).await;
        cache.check().await;
        assert!(cache.held.is_none(), "expired data was kept");
    }
    client.abort();
    manager.abort();
    let _ = client.await;
    let _ = manager.await;
}

thread_local! {
    static RUNTIME: RefCell<tokio::runtime::Runtime> = RefCell::new(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("build runtime"),
    );
}

fuzz_target!(|data: &[u8]| {
    RUNTIME.with_borrow_mut(|runtime| runtime.block_on(run(data)));
});
