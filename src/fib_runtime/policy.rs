//! Resolve against the accepted, detached source snapshot. A publication can
//! change a named set or dataset without changing any selected RIB route.
use super::{Arc, BTreeMap, FibTableConfig, watch};
use crate::config::AcceptedConfigSnapshot;

pub(super) type Source = watch::Receiver<Arc<AcceptedConfigSnapshot>>;

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Policies {
    pub(super) chains: BTreeMap<String, Arc<rustbgpd_policy::PolicyChain>>,
    sources: [u8; 32],
}

impl Policies {
    pub(crate) fn resolve(
        tables: &[FibTableConfig],
        accepted: Option<&AcceptedConfigSnapshot>,
    ) -> Result<Self, String> {
        let mut policies = Self::default();
        for table in tables {
            let Some(name) = table.policy.as_ref() else {
                continue;
            };
            if policies.chains.contains_key(name) {
                continue;
            }
            let snapshot =
                accepted.ok_or_else(|| format!("no accepted catalog for FIB policy {name}"))?;
            let chain = snapshot
                .config_ref()
                .fib_policy(&table.name, name)
                .map_err(|error| error.to_string())?;
            policies.chains.insert(name.clone(), Arc::new(chain));
        }
        if !policies.chains.is_empty() {
            policies.sources = accepted
                .expect("resolved policy has a catalog")
                .source_manifest()
                .external_sources_sha256();
        }
        Ok(policies)
    }

    pub(super) async fn changed(&self, source: &mut Option<Source>) -> Arc<AcceptedConfigSnapshot> {
        if !self.chains.is_empty()
            && let Some(rx) = source
            && rx.changed().await.is_ok()
        {
            return Arc::clone(&rx.borrow_and_update());
        }
        std::future::pending().await
    }
}
