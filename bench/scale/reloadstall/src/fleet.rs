//! Concurrent peers for large-roster tests. One reader per TCP session; never
//! carry observations across connections, even on a prepared restart.
use super::*;
use std::io::BufRead;
use table::{feed, Table};

mod table;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Rr,
    Rs,
    Flow,
}

#[derive(Clone, Copy, Debug)]
struct Spec {
    role: Role,
    id: u32,
    n: u32,
}

impl Spec {
    fn asn(self) -> u32 {
        if self.role == Role::Rs {
            4_200_000_000 + self.id / 2
        } else {
            65000
        }
    }

    fn ip(self) -> Ipv4Addr {
        let (net, i) = if self.id >= self.n + 200 {
            (83, self.id - self.n - 200)
        } else if self.id >= self.n {
            (82, self.id - self.n)
        } else {
            (81, self.id)
        };
        Ipv4Addr::new(
            127,
            net,
            (i / 250).try_into().unwrap(),
            (i % 250 + 1).try_into().unwrap(),
        )
    }

    fn families(self) -> &'static [(Afi, Safi)] {
        match self.role {
            Role::Rr => required_families(true),
            Role::Rs => &[(Afi::Ipv4, Safi::Unicast)],
            Role::Flow => &[(Afi::Ipv4, Safi::FlowSpec)],
        }
    }

    fn open(self, gr: bool) -> Message {
        let mut open = stub_open(self.id, self.asn(), false);
        open.hold_time = 12;
        open.capabilities
            .retain(|c| !matches!(c, Capability::MultiProtocol { .. }));
        let mut families = Vec::new();
        for &(afi, safi) in self.families() {
            open.capabilities
                .push(Capability::MultiProtocol { afi, safi });
            families.push(GracefulRestartFamily {
                afi,
                safi,
                forwarding_preserved: false,
            });
        }
        if gr {
            open.capabilities.push(Capability::GracefulRestart {
                restart_state: false,
                notification: false,
                restart_time: 30,
                families,
            });
        }
        Message::Open(open)
    }
}

#[derive(Default)]
struct View {
    table: Table,
    up: bool,
    expected_close: bool,
    lost: usize,
    retries: usize,
    established: usize,
    cease: usize,
    restarting: bool,
    max_gap_ms: u128,
    refresh: bool,
    slow: bool,
}

type State = Arc<Mutex<View>>;

async fn read_msg(stream: &mut TcpStream, buf: &mut BytesMut) -> std::io::Result<Message> {
    loop {
        if let Some(len) = peek_message_length(buf, MAX_MESSAGE_LEN).unwrap() {
            if buf.len() >= usize::from(len) {
                let mut packet = buf.split_to(usize::from(len)).freeze();
                return Ok(decode_message(&mut packet, MAX_MESSAGE_LEN).unwrap());
            }
        }
        buf.reserve(4096);
        if stream.read_buf(buf).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
    }
}

async fn session(spec: Spec, state: &State, gr: bool, flap: bool) -> std::io::Result<()> {
    let sock = TcpSocket::new_v4()?;
    sock.bind((spec.ip(), 0).into())?;
    let mut stream = sock.connect((Ipv4Addr::LOCALHOST, 1790).into()).await?;
    stream.set_nodelay(true)?;
    stream
        .write_all(&encode_message(&spec.open(gr)).unwrap())
        .await?;
    let mut buf = BytesMut::with_capacity(8192);
    let mut keep = tokio::time::interval(Duration::from_secs(3));
    let ka = encode_message(&Message::Keepalive).unwrap();
    let mut last = None;
    let mut opened = false;
    loop {
        let msg = tokio::select! {
            _ = keep.tick(), if opened => {
                stream.write_all(&ka).await?;
                continue;
            }
            msg = read_msg(&mut stream, &mut buf) => msg?,
        };
        match msg {
            Message::Open(o) => {
                assert_eq!(missing_family(&o, spec.families()), None, "{spec:?}");
                state.lock().unwrap().restarting = o.capabilities.iter().any(|c| {
                    matches!(
                        c,
                        Capability::GracefulRestart {
                            restart_state: true,
                            ..
                        }
                    )
                });
                opened = true;
                keep.tick().await;
                stream.write_all(&ka).await?;
            }
            Message::Keepalive => {
                let now = Instant::now();
                if let Some(prev) = last.replace(now) {
                    let mut v = state.lock().unwrap();
                    v.max_gap_ms = v.max_gap_ms.max(now.duration_since(prev).as_millis());
                } else {
                    assert!(opened);
                    {
                        let mut v = state.lock().unwrap();
                        v.up = true;
                        v.established += 1;
                    }
                    if flap {
                        return Ok(());
                    }
                    stream.write_all(&feed(spec)).await?;
                }
            }
            Message::Update(u) => state.lock().unwrap().table.update(spec, &u),
            Message::Notification(n) => {
                if n.code == NotificationCode::Cease {
                    state.lock().unwrap().cease += 1;
                } else {
                    eprintln!("{spec:?} {n:?}");
                }
                return Ok(());
            }
            Message::RouteRefresh(_) => stream.write_all(&feed(spec)).await?,
            other => panic!("unexpected message on {spec:?}: {other:?}"),
        }
        let (refresh, slow) = {
            let mut v = state.lock().unwrap();
            (std::mem::take(&mut v.refresh), v.slow)
        };
        if refresh {
            for &(afi, safi) in spec.families() {
                let req = Message::RouteRefresh(RouteRefreshMessage::new(afi, safi));
                stream.write_all(&encode_message(&req).unwrap()).await?;
            }
        }
        if slow {
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
    }
}

async fn dial(spec: Spec, state: State, gr: bool, flap: bool) {
    loop {
        let result = session(spec, &state, gr, flap).await;
        {
            let mut v = state.lock().unwrap();
            if v.up {
                if !flap && !v.expected_close {
                    eprintln!("lost {spec:?}: {result:?}");
                    v.lost += 1;
                }
            } else {
                v.retries += 1;
                if v.retries == 1 {
                    eprintln!("retry {spec:?}: {result:?}");
                }
            }
            v.up = false;
            v.table = Table::default();
            if v.expected_close {
                return;
            }
        }
        if !flap {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
}

struct Peer {
    spec: Spec,
    view: State,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Peer {
    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            // Don't let a late completion clear the next connection's state.
            let _ = tokio::runtime::Handle::current().block_on(task);
        }
        let mut v = self.view.lock().unwrap();
        v.up = false;
        v.expected_close = false;
        v.slow = false;
        v.refresh = false;
        v.table = Table::default();
    }
}

fn status(peers: &[Peer], tag: bool) {
    let (mut up, mut exact, mut lost, mut retries, mut established, mut cease, mut restarting) =
        (0, 0, 0, 0, 0, 0, 0);
    let mut gap = 0;
    let mut missing = None;
    for p in peers {
        let v = p.view.lock().unwrap();
        if v.up {
            up += 1;
            restarting += usize::from(v.restarting);
            if !v.refresh && v.table.exact(p.spec, tag) {
                exact += 1;
            } else if missing.is_none() {
                missing = Some((p.spec.id, v.table.count()));
            }
        }
        lost += v.lost;
        retries += v.retries;
        established += v.established;
        cease += v.cease;
        gap = gap.max(v.max_gap_ms);
    }
    let (id, count) = missing.unwrap_or((u32::MAX, 0));
    println!("{up} {exact} {lost} {retries} {established} {cease} {restarting} {gap} {id} {count}");
}

pub(super) fn run(args: &[String]) {
    let role = match args[0].as_str() {
        "rr" | "dyn" => Role::Rr,
        "rs" => Role::Rs,
        "flow" => Role::Flow,
        _ => panic!("expected rr, dyn, rs or flow"),
    };
    let n: u32 = args[1].parse().unwrap();
    let mut peers: Vec<_> = (0..n + 200 + if role == Role::Rr { 2 } else { 0 })
        .map(|id| Peer {
            spec: Spec { role, id, n },
            view: State::default(),
            task: None,
        })
        .collect();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |err| {
        hook(err);
        std::process::exit(1);
    }));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let _guard = rt.enter();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let cmd = fields.next().unwrap();
        if cmd == "status" {
            status(&peers, fields.next() == Some("tag"));
            continue;
        }
        let lo: usize = fields.next().unwrap().parse().unwrap();
        let hi: usize = fields.next().unwrap().parse().unwrap();
        let gr = fields.next() == Some("gr");
        for p in &mut peers[lo..hi] {
            match cmd {
                "open" | "flap" => {
                    p.stop();
                    p.task = Some(rt.spawn(dial(p.spec, p.view.clone(), gr, cmd == "flap")));
                }
                "close" => p.stop(),
                "expect" => p.view.lock().unwrap().expected_close = true,
                "slow" => {
                    let mut v = p.view.lock().unwrap();
                    v.table = Table::default();
                    v.refresh = true;
                    v.slow = true;
                }
                "resume" => p.view.lock().unwrap().slow = false,
                _ => panic!("unknown command {cmd}"),
            }
        }
        println!("ok");
    }
}
