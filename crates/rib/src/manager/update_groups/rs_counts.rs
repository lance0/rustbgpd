//! Presence only: single-best RFC 7947 suppression is a property of (RS ASN,
//! target ASN), except that split horizon already removed the winner's own slot.

use std::sync::Arc;

use smallvec::SmallVec;

use super::{AttrSet, FastMap, LargeCommunity, PeerId, ShardedMap, source_control_input};
use crate::manager::distribution::rs_control::RsControlVerdicts;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Term {
    /// A standard 0:T denies T at every RS.
    Target(u32),
    /// This RS suppresses every otherwise unnamed target.
    Generic(u32),
    /// Exact minus generic (and minus any standard target deny).
    Named(u32, u32),
}

/// Retain the indexed generation for a later inverse, not one copy of its
/// target verdicts per prefix. `None` is a winner already blocked by OTC.
#[derive(Debug, Clone)]
pub(super) struct Seed {
    pub(super) source: PeerId,
    pub(super) attrs: Option<Arc<AttrSet>>,
}

/// Three standard 0:T targets need 15 terms: three target denies, three
/// generic RS denies, and their nine overlaps. Bound the *whole* projection,
/// including named allow exceptions, so distinct winning sources cannot
/// turn one shared wide allow list into sources × targets resident counters.
/// A row past the cap keeps exact postings that members still walk on
/// install: `RS:0:0` with 16 or more `RS:1:X` allows (`rs_all`, every
/// rs-control member) and `0:RS` with 14 or more allows (under the RS ASN,
/// every member of that RS); four or more standard `0:T` targets post under
/// each named target, walked only by those targets.
const MAX_TERMS: usize = 16;

struct Terms(SmallVec<[(Term, i8); MAX_TERMS]>);

#[derive(Default)]
struct Controls {
    standard: SmallVec<[u32; 2]>,
    large: SmallVec<[LargeCommunity; 3]>,
}

impl Terms {
    fn push(&mut self, term: Term, weight: i8) -> Option<()> {
        if self.0.len() == MAX_TERMS {
            return None;
        }
        self.0.push((term, weight));
        Some(())
    }

    fn new(standard: &[u32], large: &[LargeCommunity]) -> Option<Self> {
        let mut controls = FastMap::<u32, Controls>::default();
        let mut targets = SmallVec::<[u32; 3]>::new();
        for &community in standard {
            let admin = community >> 16;
            if admin == 0 {
                targets.push(community);
                // 0:R is also announce-to-none at R, and specifically denies R.
                controls
                    .entry(community)
                    .or_default()
                    .standard
                    .push(community);
            } else {
                controls.entry(admin).or_default().standard.push(community);
            }
        }
        targets.sort_unstable();
        targets.dedup();
        for &lc in large.iter().filter(|lc| lc.local_data1 <= 1) {
            controls.entry(lc.global_admin).or_default().large.push(lc);
        }
        let mut terms = Self(SmallVec::new());
        for &t in &targets {
            terms.push(Term::Target(t), 1)?;
        }
        for (rs, scoped) in controls {
            let verdicts = RsControlVerdicts::new(&scoped.standard, &scoped.large, rs);
            let generic = verdicts.generic().0;
            if generic {
                terms.push(Term::Generic(rs), 1)?;
                // Both the standard target and generic RS term already
                // count this slot. Subtract their intersection once.
                for &t in &targets {
                    terms.push(Term::Named(rs, t), -1)?;
                }
            }
            for (t, (denied, _prepend)) in verdicts.named() {
                // Standard denies already win everywhere. Prepend and scrub
                // affect the payload, never the presence of the slot.
                if denied != generic && targets.binary_search(&t).is_err() {
                    terms.push(Term::Named(rs, t), if denied { 1 } else { -1 })?;
                }
            }
        }
        Some(terms)
    }
}

/// Keyed by None for the group total, Some for its split-horizon exception.
/// The per-family signed count of each term is dropped on return to zero.
#[derive(Debug, Default)]
pub(super) struct Counts(pub(super) ShardedMap<(Option<PeerId>, Term), [i64; 2]>);

impl Counts {
    /// False leaves the index unchanged: this row needs exact postings.
    pub(super) fn apply(&mut self, seed: &Seed, slot: usize, sign: i64) -> bool {
        let (standard, large) = source_control_input(seed.attrs.as_ref());
        let Some(terms) = Terms::new(standard, large) else {
            return false;
        };
        for (term, weight) in terms.0 {
            for source in [None, Some(seed.source)] {
                let key = (source, term);
                let counts = self.0.get_or_default(key);
                counts[slot] += sign * i64::from(weight);
                if *counts == [0; 2] {
                    self.0.remove(&key);
                }
            }
        }
        true
    }

    pub(super) fn adjustment(&self, member: PeerId, (rs, target): (u32, u32)) -> [i64; 2] {
        if self.0.is_empty() {
            return [0; 2];
        }
        let mut adjust = [0; 2];
        for term in [
            Term::Target(target),
            Term::Generic(rs),
            Term::Named(rs, target),
        ] {
            for (source, sign) in [(None, -1), (Some(member), 1)] {
                if let Some(counts) = self.0.get(&(source, term)) {
                    adjust[0] += sign * counts[0];
                    adjust[1] += sign * counts[1];
                }
            }
        }
        adjust
    }
}
