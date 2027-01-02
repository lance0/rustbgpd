use super::{ResolvedSrv6, ResolvedVrf, VrfSids};
use std::collections::{BTreeSet, HashMap};
use std::net::Ipv6Addr;

impl VrfSids {
    pub(crate) fn addresses(self) -> impl Iterator<Item = Ipv6Addr> {
        [self.dt46, self.dt4, self.dt6].into_iter().flatten()
    }
}

impl ResolvedSrv6 {
    // The planner and the kernel owner must agree on which bindings drain.
    // A disjoint replacement can coexist, unless another table needs one
    // of our old addresses. An address cannot host two endpoint behaviors.
    pub(crate) fn continuous_tables(&self, next: &Self) -> BTreeSet<u32> {
        self.continuous_tables_from(next, |v| v.sids)
    }

    // `published` gives the SIDs that are really announced.
    pub(crate) fn continuous_tables_from(
        &self,
        next: &Self,
        published: impl Fn(&ResolvedVrf) -> VrfSids,
    ) -> BTreeSet<u32> {
        if self.source_address != next.source_address
            || self.underlay_device != next.underlay_device
        {
            return BTreeSet::new();
        }
        let wanted: HashMap<_, _> = next.vrfs.iter().map(|v| (v.table_id, v)).collect();
        let occupied: BTreeSet<_> = next.vrfs.iter().flat_map(|v| v.sids.addresses()).collect();
        self.vrfs
            .iter()
            .filter_map(|v| {
                let n = wanted.get(&v.table_id)?;
                let sids = published(v);
                (v.device == n.device
                    && (sids == n.sids || sids.addresses().all(|sid| !occupied.contains(&sid))))
                .then_some(v.table_id)
            })
            .collect()
    }
}
