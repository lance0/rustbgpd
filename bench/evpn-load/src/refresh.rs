//! Check replay on the wire independently of the receiver's existing table.

use super::{Afi, Message, Safi, Shape};
use rustbgpd_wire::{RouteRefreshMessage, RouteRefreshSubtype};

pub(super) fn request() -> Message {
    Message::RouteRefresh(RouteRefreshMessage::new(Afi::L2Vpn, Safi::Evpn))
}

#[derive(Clone, Copy, Debug, Default)]
enum Phase {
    #[default]
    Idle,
    Plain,
    AwaitBegin,
    Enhanced,
    Ended,
}

#[derive(Default)]
pub(super) struct Refresh {
    phase: Phase,
    missing: Vec<u64>,
    expected: usize,
    remaining: usize,
}

impl Refresh {
    pub(super) fn start(&mut self, enhanced: bool, shape: Shape, shifts: &[u64], me: u32) {
        self.phase = if enhanced {
            Phase::AwaitBegin
        } else {
            Phase::Plain
        };
        self.missing.clear();
        self.missing
            .resize((shape.clients as usize * shape.block()).div_ceil(64), 0);
        self.expected = 0;
        // The oldest `shift` entries leave each window. Its tail is the exact
        // intersection with the next window, even when the pool wraps. Churn
        // alone never announces these routes, so it cannot satisfy the check.
        for origin in 0..shape.clients {
            if origin == me {
                continue;
            }
            let base = origin as usize * shape.block();
            let n = shifts[origin as usize];
            let type2 = shape.window2(n).skip(shape.shift2 as usize);
            let type5 = shape
                .window5(n)
                .skip(shape.shift5 as usize)
                .map(|i| shape.pool2() + i);
            for offset in type2.chain(type5) {
                let bit = base + offset as usize;
                self.missing[bit / 64] |= 1 << (bit % 64);
                self.expected += 1;
            }
        }
        self.remaining = self.expected;
    }

    pub(super) fn marker(&mut self, message: &Message) -> anyhow::Result<()> {
        let Message::RouteRefresh(rr) = message else {
            return Ok(());
        };
        // A request from the reflector is not part of its reply to us.
        if rr.subtype() == RouteRefreshSubtype::Normal {
            return Ok(());
        }
        anyhow::ensure!(
            rr.afi() == Some(Afi::L2Vpn) && rr.safi() == Some(Safi::Evpn) && rr.orf.is_none(),
            "unexpected refresh marker {rr:?}: {}",
            self.evidence()
        );
        match (self.phase, rr.subtype()) {
            (Phase::AwaitBegin, RouteRefreshSubtype::BoRR) => self.phase = Phase::Enhanced,
            (Phase::Enhanced, RouteRefreshSubtype::EoRR) => {
                // Close before checking: later announcements cannot repair an early EoRR.
                self.phase = Phase::Ended;
                anyhow::ensure!(
                    self.complete(),
                    "incomplete replay at EoRR: {}",
                    self.evidence()
                );
            }
            _ => anyhow::bail!("unexpected refresh marker {rr:?}: {}", self.evidence()),
        }
        Ok(())
    }

    pub(super) fn observe(&mut self, bit: usize) {
        if self.remaining == 0 || !matches!(self.phase, Phase::Plain | Phase::Enhanced) {
            return;
        }
        let word = &mut self.missing[bit / 64];
        let mask = 1u64 << (bit % 64);
        if *word & mask != 0 {
            *word &= !mask;
            self.remaining -= 1;
        }
    }

    pub(super) fn complete(&self) -> bool {
        self.expected != 0
            && self.remaining == 0
            && matches!(self.phase, Phase::Plain | Phase::Ended)
    }

    pub(super) fn evidence(&self) -> String {
        let first = self
            .missing
            .iter()
            .enumerate()
            .find(|(_, word)| **word != 0)
            .map(|(i, word)| i * 64 + word.trailing_zeros() as usize);
        format!(
            "phase={:?} stable_expected={} missing={} first_missing_bit={first:?}",
            self.phase, self.expected, self.remaining
        )
    }
}
