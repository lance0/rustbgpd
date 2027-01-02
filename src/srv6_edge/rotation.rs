//! The SID sets of one table beside the published one. The RIB keys, import
//! book and prefix observer never move. A set goes from wanted through
//! installing, published and retiring to former. It keeps its receipts until
//! its kernel rows have gone.
use super::{Duration, Fault, Instant, Kernel, ReceiptBinding, Rib, Vrf, confirm_clear};
use crate::config::VrfSids;
use crate::kernel_route_notify::absence::Retry;
use rustbgpd_evpn_linux::linux::srv6::Behavior;
use std::net::Ipv6Addr;

const GRACE: Duration = Duration::from_secs(10);

pub(super) enum Rotation {
    /// Never announced.
    Installing(Vrf),
    /// `until` is set once the RIB has accepted every replacement.
    Retiring { old: Vrf, until: Option<Instant> },
}

impl Rotation {
    fn set(&self) -> &Vrf {
        match self {
            Self::Installing(v) | Self::Retiring { old: v, .. } => v,
        }
    }
}

impl Vrf {
    /// Every set that can own a SID, the published one first.
    pub(super) fn sets(&self) -> impl Iterator<Item = &Self> {
        std::iter::once(self)
            .chain(self.rotation.iter().map(|r| r.set()))
            .chain(&self.former)
    }

    pub(super) fn owned_sids(&self) -> impl Iterator<Item = Ipv6Addr> {
        self.sets().flat_map(|v| v.services.iter().map(|s| s.0))
    }

    /// The published SIDs, which can lag behind the plan.
    pub(super) fn published_sids(&self) -> VrfSids {
        let sid = |behavior| {
            let mut services = self.services.iter();
            services.find(|s| s.1 == behavior).map(|s| s.0)
        };
        VrfSids {
            dt4: sid(Behavior::Dt4),
            dt6: sid(Behavior::Dt6),
            dt46: sid(Behavior::Dt46),
        }
    }

    pub(super) fn retiring(&self) -> bool {
        matches!(self.rotation.as_deref(), Some(Rotation::Retiring { .. }))
    }

    /// Ask for the SIDs of `next`. A later call replaces an earlier one.
    pub(super) fn want_sids(&mut self, mut next: Self) {
        self.wanted = None;
        if self.services == next.services {
            self.republish |= self.structure != next.structure;
            self.structure = next.structure;
            self.locator = next.locator;
            if !self.retiring() {
                self.set_aside();
            }
            return;
        }
        match self.rotation.take().map(|r| *r) {
            Some(Rotation::Installing(mut set)) if set.services == next.services => {
                set.structure = next.structure;
                set.locator = next.locator;
                self.rotation = Some(Box::new(Rotation::Installing(set)));
            }
            // An undo. All of these SIDs are still installed, so publish them
            // again. The next turn reads them back before it does.
            Some(Rotation::Retiring { mut old, .. })
                if old.services == next.services && old.claims.len() == old.services.len() =>
            {
                old.structure = next.structure;
                old.locator = next.locator;
                self.publish_set(old);
                self.status.ready = false;
            }
            rotation => {
                self.rotation = rotation.map(Box::new);
                next.importing = false;
                self.wanted = Some(Box::new(next));
            }
        }
    }

    fn publish_set(&mut self, mut set: Self) {
        std::mem::swap(&mut self.services, &mut set.services);
        std::mem::swap(&mut self.claims, &mut set.claims);
        std::mem::swap(&mut self.status.sids, &mut set.status.sids);
        std::mem::swap(&mut self.locator, &mut set.locator);
        std::mem::swap(&mut self.structure, &mut set.structure);
        std::mem::swap(&mut self.receipt_binding, &mut set.receipt_binding);
        self.republish = true;
        self.rotation = Some(Box::new(Rotation::Retiring {
            old: set,
            until: None,
        }));
    }

    pub(super) fn set_aside(&mut self) {
        if let Some(rotation) = self.rotation.take() {
            let (Rotation::Installing(set) | Rotation::Retiring { old: set, .. }) = *rotation;
            self.add_former(set);
        }
    }

    /// Repeated edits can give up the same SIDs while an earlier set of them
    /// cannot be removed.
    pub(super) fn add_former(&mut self, set: Self) {
        match self.former.iter_mut().find(|f| f.services == set.services) {
            Some(former) => former.claims.extend(set.claims),
            None => self.former.push(set),
        }
    }

    /// A route that the RIB did not replace yet still has a retiring SID. Add
    /// the SID again if it vanished, or say why that fails.
    pub(super) async fn keep_retiring(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
    ) -> Result<(), String> {
        let used = self.announced_count() != 0;
        if let Some(Rotation::Retiring { old, until: None }) = self.rotation.as_deref_mut()
            && used
            && old.claims.len() == old.services.len()
            && let Err(Fault::Lost(reason) | Fault::Pending(reason)) =
                old.ensure(kernel, underlay).await
        {
            return Err(format!("retiring SID still in use: {reason}"));
        }
        Ok(())
    }

    /// The first step of a turn. An edit that needs the address of a retiring
    /// SID does not wait for the grace time: the address changes its action.
    pub(super) async fn advance_rotation(
        &mut self,
        kernel: &mut impl Kernel,
    ) -> Result<(), String> {
        let unused = match (self.rotation.as_deref(), self.wanted.as_deref()) {
            (Some(Rotation::Installing(_)), wanted) => wanted.is_some(),
            (
                Some(Rotation::Retiring {
                    old,
                    until: Some(until),
                }),
                wanted,
            ) => {
                Instant::now() >= *until
                    || wanted.is_some_and(|next| {
                        old.owned_sids()
                            .any(|sid| next.owned_sids().any(|s| s == sid))
                    })
            }
            _ => false,
        };
        if unused {
            self.set_aside();
        }
        if self.rotation.is_none()
            && let Some(next) = self.wanted.take()
        {
            self.rotation = Some(Box::new(Rotation::Installing(*next)));
        }
        self.remove_former(kernel).await
    }

    /// Nobody uses these SIDs. One that stays delays only a set that needs
    /// its address, and the next turn tries again.
    pub(super) async fn remove_former(&mut self, kernel: &mut impl Kernel) -> Result<(), String> {
        let mut errors = Vec::new();
        for i in (0..self.former.len()).rev() {
            let set = &mut self.former[i];
            match set.drain_sids(kernel, false).await {
                Ok(()) => {
                    self.former.swap_remove(i);
                }
                Err(error) => errors.push(format!(
                    "former SID {} not removed: {error}",
                    set.status.sids.join(", ")
                )),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub(super) async fn install_replacement(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
        rib: &Rib,
    ) -> Result<(), String> {
        if let Err(reason) = self.check_sids(kernel, underlay, rib).await {
            // Without announcements the published set has no users to keep.
            // Its receipts can still be the only proof for imports that were
            // installed for an earlier VRF interface. Those go first.
            if self.announced_count() != 0
                || (self.importing
                    && self.receipt_binding != ReceiptBinding::Current
                    && (self.status.installed_routes != 0
                        || !confirm_clear(kernel, self.status.table_id, &mut Retry::default())
                            .await?))
            {
                return Err(reason);
            }
        }
        let Some(Rotation::Installing(next)) = self.rotation.as_deref_mut() else {
            return Ok(());
        };
        if let Err(reason) = next.check_sids(kernel, underlay, rib).await {
            // Failure of the new set says nothing about the published one.
            self.withdraw_missing_prefixes(kernel, rib).await?;
            return Err(format!("replacement SID pending: {reason}"));
        }
        if let Some(Rotation::Installing(next)) = self.rotation.take().map(|r| *r) {
            self.publish_set(next);
            self.verified = true;
        }
        Ok(())
    }

    /// The last step of a turn that got every answer from the RIB. Repeated
    /// turns do not extend the grace time. A prefix that came back during the
    /// turn can still have the previous SID; the next turn sends it again.
    pub(super) fn finish_rotation(&mut self) -> Result<(), String> {
        if self.resend.is_empty()
            && let Some(Rotation::Retiring { until, .. }) = self.rotation.as_deref_mut()
        {
            until.get_or_insert(Instant::now() + GRACE);
        }
        if self.wanted.is_some() {
            return Err("waiting for previous SID retirement".into());
        }
        Ok(())
    }
}
