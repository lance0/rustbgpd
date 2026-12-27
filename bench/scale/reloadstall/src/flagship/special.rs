use super::*;
use rustbgpd_wire::LargeCommunity;

// Source peer per (prefix, path slot); zero is absent. Only RR peer 6 has
// two slots. Learn each wire ID; withdrawing one must preserve its sibling.
type View = [[u32; 2]; 2];

#[derive(Default)]
pub(super) struct Paths {
    live: View,
    want: View,
    ids: View,
    generation: u32,
}

impl Paths {
    pub(super) fn empty(&self) -> bool {
        self.live == [[0; 2]; 2]
    }

    pub(super) fn apply(
        &mut self,
        me: u32,
        entry: &Ipv4NlriEntry,
        attrs: Option<&[PathAttribute]>,
    ) -> bool {
        let [198, 19, key @ 0..=1, 0] = entry.prefix.addr.octets() else {
            return false;
        };
        if entry.prefix.len != 24 {
            return false;
        }
        let rr = ibgp_rr_asn() != 0;
        let key = key as usize;
        let slot = if add_path(me) {
            let ids = &mut self.ids[key];
            let active = &self.live[key];
            let known = (0..2).find(|&s| active[s] != 0 && ids[s] == entry.path_id);
            let slot = known
                .or_else(|| {
                    (0..2).find(|&s| attrs.is_some() && active[s] == 0 && self.want[key][s] != 0)
                })
                .unwrap_or_else(|| fail(format_args!("special peer={me} wrong path ID {entry:?}")));
            ids[slot] = entry.path_id;
            slot
        } else {
            0
        };
        let want = self.want[key][slot];
        let live = &mut self.live[key][slot];
        match attrs {
            Some(attrs) if want != 0 => {
                let (generation, stale) = check_attrs(attrs, want, false);
                if stale || (!rr && generation != self.generation) {
                    fail(format_args!(
                        "special peer={me} {entry:?} generation={generation} stale={stale}"
                    ));
                }
            }
            None if want == 0 && *live != 0 => {}
            _ => fail(format_args!(
                "special peer={me} {entry:?} live={live} want={want} attrs={attrs:?}"
            )),
        }
        *live = want;
        true
    }
}

// 4 wins the router-ID tie. Both RR sources are non-clients. On the RS,
// 6 rejects 4 by policy; 9 and 10 have the same control denial, but only
// 9 can fall back to 5. Peer 11 is denied the other prefix instead.
fn expected(me: u32, [winner, alternate]: [u32; 2]) -> View {
    let best = if winner != 0 { winner } else { alternate };
    let mut view = [[if best == me { 0 } else { best }, 0]; 2];
    if ibgp_rr_asn() != 0 {
        match me {
            4 | 5 => view = [[0; 2]; 2],
            6 => view = [[winner, alternate]; 2],
            _ => {}
        }
    } else if winner != 0 {
        match me {
            6 => view = [[alternate, 0]; 2],
            9 => view[0][0] = alternate,
            10 => view[0][0] = 0,
            11 => view[1][0] = 0,
            _ => {}
        }
    }
    view
}

pub(super) async fn run(ctx: &Ctx, stubs: &[Stub], round: u32) {
    let prefixes = [0, 1].map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 19, i, 0), 24));
    let plant = std::env::var("RELOADSTALL_PLANT").as_deref() == Ok("special");
    let mut active = [0; 2];
    for (source, up) in [(4u32, true), (5, true), (4, false), (5, false)] {
        active[(source - 4) as usize] = if up { source } else { 0 };
        // Arm every receiver before sending: a forbidden path must fail even
        // if a later replacement would give the right settled table.
        for me in 0..ctx.n_peers {
            let mut table = ctx.obs[me as usize].live.lock().unwrap();
            table.special.want = expected(me, active);
            table.special.generation = tag(round);
        }
        let since = Instant::now();
        let tx = &stubs[source as usize].tx;
        for (key, prefix) in prefixes.iter().enumerate() {
            let entry = Ipv4NlriEntry {
                prefix: *prefix,
                path_id: 0,
            };
            let message = if up {
                let mut attrs = base_attrs(source);
                if source == 4 && ibgp_rr_asn() == 0 {
                    attrs.push(if key == 0 {
                        PathAttribute::Communities(vec![stub_asn(9), stub_asn(10)])
                    } else {
                        PathAttribute::LargeCommunities(vec![LargeCommunity::new(
                            4_200_000_000,
                            0,
                            stub_asn(11),
                        )])
                    });
                }
                if plant && source == 4 && key == 0 {
                    attrs.push(PathAttribute::Med(4242));
                }
                Message::Update(UpdateMessage::build(
                    &[entry],
                    &[],
                    &attrs,
                    true,
                    false,
                    Ipv4UnicastMode::Body,
                ))
            } else {
                withdraw_msg(&[*prefix])
            };
            if tx.send(message.into()).await.is_err() {
                fail(format_args!("special sender {source} closed"));
            }
        }
        let what = format!("special round={round} active={active:?}");
        promptly(&what, since, || {
            ctx.obs.iter().all(|obs| {
                let table = obs.live.lock().unwrap();
                table.special.live == table.special.want
            })
        })
        .await;
    }
}
