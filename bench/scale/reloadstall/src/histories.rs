//! Line protocol for tests/interop/large-histories. Only the reader sees wire data.
use super::*;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::net::{Shutdown, TcpStream as Stream};
use std::thread;
use wire::{connect, recv, send};

mod rx;
mod tx;
mod wire;

const N: u32 = 50_000;
const TAIL: u32 = 45_000;
const V6: u32 = 1024;
const VPN: u32 = 20_000;
const EVPN: u32 = 10_000;
const FLOW: u32 = 256;

fn ip(id: u32) -> Ipv4Addr {
    Ipv4Addr::new(127, 81, 0, id.try_into().unwrap())
}

struct View {
    id: u32,
    shape: String,
    sizes: Vec<u32>,
    paths: Vec<Vec<Option<u32>>>,
    counts: [u32; 6],
    markers: [bool; 6],
    floor: u32,
    gone: bool,
    second_reset: bool,
    probe: u32,
    tagged: bool,
    drained: u32,
    replayed: u32,
    repeated: Vec<bool>,
    refresh: bool,
    paused: bool,
    closing: bool,
}

impl View {
    fn new(id: u32, shape: &str) -> Self {
        let sizes = match shape {
            "mixed" => vec![N, V6, VPN, EVPN, FLOW],
            // The reflector requests all RTs. The client requests none.
            "rtc" => vec![N, V6, 0, 0, FLOW, 1],
            "source" => vec![],
            _ => vec![N],
        };
        Self {
            id,
            shape: shape.into(),
            paths: sizes.iter().map(|&n| vec![None; n as usize]).collect(),
            sizes,
            counts: [0; 6],
            markers: [false; 6],
            floor: match shape {
                "own" => 16384,
                "deny" => 24576,
                _ => 0,
            },
            gone: false,
            second_reset: false,
            probe: 0,
            tagged: false,
            drained: 0,
            replayed: 0,
            repeated: vec![false; if id >= 10 { N as usize } else { 0 }],
            refresh: false,
            paused: false,
            closing: false,
        }
    }

    fn row(&mut self, f: usize, index: u32, path: u32, med: Option<u32>) {
        if f == 0 && index == N && self.id >= 10 {
            self.probe = med.unwrap_or_default();
            return;
        }
        assert!(
            self.sizes.get(f).is_some_and(|&size| index < size),
            "forbidden peer {} family {f} key {index}",
            self.id
        );
        let slot = &mut self.paths[f][index as usize];
        if let Some(value) = med {
            assert_eq!(value, 1, "peer {} family {f} key {index}", self.id);
            assert!(
                f != 0 || index >= self.floor && (!self.gone || index >= N / 2),
                "forbidden peer {} key {index}",
                self.id
            );
            if let Some(old) = slot.replace(path) {
                assert_eq!(old, path, "extra path peer {} key {index}", self.id);
                // A rewound resend can repeat a page. Neither an authorized
                // replay nor an unsolicited one is complete on row count alone.
                if f == 0 && !self.repeated[index as usize] {
                    self.repeated[index as usize] = true;
                    self.replayed += 1;
                    self.drained += u32::from(self.tagged);
                    assert!(
                        self.refresh || self.replayed < N - self.floor,
                        "repeated table peer {}",
                        self.id
                    );
                }
            } else {
                self.counts[f] += 1;
            }
        } else {
            assert_eq!(
                slot.take(),
                Some(path),
                "unknown withdrawal peer {} family {f} key {index}",
                self.id
            );
            assert!(
                f != 0 || index < N / 2 || (self.second_reset && index >= TAIL),
                "withdrawn live GR route peer {} key {index}",
                self.id
            );
            self.counts[f] -= 1;
        }
    }

    fn eor(&mut self, f: usize) {
        if self.id >= 10 && !self.markers[f] {
            let expected = self.sizes[f] - if f == 0 { self.floor } else { 0 };
            assert_eq!(
                self.counts[f], expected,
                "early EOR peer {} family {f}",
                self.id
            );
            self.markers[f] = true;
        }
    }

    fn exact(&self, floor: u32) -> bool {
        self.sizes.iter().enumerate().all(|(f, &size)| {
            self.markers[f]
                && self.counts[f] == size - if f == 0 { floor } else { 0 }
                && self.paths[f]
                    .iter()
                    .enumerate()
                    .all(|(i, p)| p.is_some() == (f != 0 || i >= floor as usize))
        })
    }
}

struct Peer {
    writer: Stream,
    view: Arc<Mutex<View>>,
}

impl Peer {
    fn open(port: u16, id: u32, shape: &str, restart: bool) -> Self {
        let (mut writer, mut buf) = connect(port, id, shape, restart);
        let mut reader = writer.try_clone().unwrap();
        let view = Arc::new(Mutex::new(View::new(id, shape)));
        let state = view.clone();
        let add = shape == "add";
        thread::spawn(move || loop {
            while state.lock().unwrap().paused {
                thread::sleep(Duration::from_millis(2));
            }
            let msg = recv(&mut reader, &mut buf);
            let mut v = state.lock().unwrap();
            match msg {
                Some(Message::Update(u)) => rx::update(&mut v, &u, add),
                Some(Message::Keepalive | Message::RouteRefresh(_)) => (),
                _ if v.closing => return,
                _ => panic!("peer {id} unexpected {msg:?}"),
            }
        });
        if id >= 10 {
            tx::eors(
                &mut writer,
                match shape {
                    "mixed" => 3,
                    "rtc" => 4,
                    _ => 1,
                },
            );
        }
        Self { writer, view }
    }
}

pub(super) fn run(port: u16) {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        hook(info);
        std::process::exit(1);
    }));
    let mut peers = BTreeMap::<u32, Peer>::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let op = args.next().unwrap();
        let id: u32 = args.next().unwrap_or("0").parse().unwrap();
        let arg = args.next().unwrap_or("");
        match op {
            "open" => {
                let peer = Peer::open(port, id, arg, args.next().is_some());
                assert!(peers.insert(id, peer).is_none());
            }
            "close" => {
                let peer = peers.remove(&id).unwrap();
                peer.view.lock().unwrap().closing = true;
                peer.writer.shutdown(Shutdown::Both).unwrap();
            }
            "table" => tx::table(&mut peers.get_mut(&id).unwrap().writer, id),
            "partial" => tx::send_v4(&mut peers.get_mut(&2).unwrap().writer, 2, N / 2, TAIL),
            "eor" => tx::eors(&mut peers.get_mut(&id).unwrap().writer, id),
            "probe" => tx::probe(
                &mut peers.get_mut(&3).unwrap().writer,
                (id != 0).then_some(id),
            ),
            "refresh" | "drain" => {
                let peer = peers.get_mut(&id).unwrap();
                let mut v = peer.view.lock().unwrap();
                v.refresh = true;
                v.repeated.fill(false);
                v.replayed = 0;
                v.drained = 0;
                if op == "refresh" {
                    tx::refresh(&mut peer.writer);
                }
            }
            "pause" => peers[&id].view.lock().unwrap().paused = arg == "on",
            "status" => {
                let v = peers[&id].view.lock().unwrap();
                println!("{} {} {} {}", v.counts[0], v.probe, v.replayed, v.drained);
                continue;
            }
            _ => {
                let mut pending = 0;
                for (&key, peer) in &mut peers {
                    let mut v = peer.view.lock().unwrap();
                    let floor = if v.shape == "shared" { id } else { v.floor };
                    match op {
                        "closing" => v.closing = true,
                        "changing" => {
                            if v.shape == if id == 1 { "shared" } else { "limit" } {
                                v.refresh = true;
                            }
                        }
                        "reset" => {
                            if v.replayed != 0 {
                                v.repeated.fill(false);
                                v.replayed = 0;
                            }
                            v.refresh = false;
                        }
                        "keep" => send(&mut peer.writer, Message::Keepalive),
                        "allow" => v.floor = floor,
                        "gone" => v.gone = id != 0,
                        "second" => v.second_reset = id != 0,
                        "swept" => {
                            if key >= 10
                                && !v.paths[0].iter().enumerate().all(|(i, p)| {
                                    p.is_some() == (i >= v.floor as usize && i < TAIL as usize)
                                })
                            {
                                pending = key;
                            }
                        }
                        "seen" => {
                            if key >= 10 && !v.paused && v.probe != id {
                                pending = key;
                            }
                        }
                        "lost" if key >= 10 => {
                            if v.paths[0][..N as usize / 2].iter().any(Option::is_some) {
                                pending = key;
                            } else {
                                v.gone = true;
                            }
                        }
                        "lost" => (),
                        "exact" => {
                            if v.exact(floor) {
                                v.floor = floor;
                            } else {
                                pending = key;
                            }
                        }
                        _ => panic!("unknown command {op}"),
                    }
                }
                println!("{pending}");
                continue;
            }
        }
        println!("ok");
    }
}
