//! Field-level diagnostics for startup-owned RPKI and MRT configuration, and
//! reload-applied BMP configuration. Compare credentials in place. Only
//! explicitly printable fields are serialized.

use std::collections::BTreeMap;

use super::{
    BmpCollector, BmpConfig, ConfigFieldImpact, DEFAULT_BMP_SYS_NAME, FieldChange, MrtConfig,
    RpkiConfig, json_config_value,
};

struct SectionFields {
    changes: Vec<FieldChange>,
    impact: ConfigFieldImpact,
    annotation: Option<&'static str>,
}

impl SectionFields {
    fn restart_required() -> Self {
        Self {
            changes: Vec::new(),
            impact: ConfigFieldImpact::RestartRequired,
            annotation: None,
        }
    }

    fn reload_applied() -> Self {
        Self {
            changes: Vec::new(),
            impact: ConfigFieldImpact::HotApplied,
            annotation: Some("reload-applied"),
        }
    }

    // The section structs differ. Keep the warning if a future schema field
    // has not yet been classified for display.
    fn finish(mut self, section: &'static str) -> Vec<FieldChange> {
        if self.changes.is_empty() {
            let (impact, annotation) = (self.impact, self.annotation);
            self.changes.push(FieldChange {
                field: section.into(),
                old: serde_json::Value::Null,
                new: serde_json::Value::Null,
                impact: Some(impact),
                annotation,
                values_summarized: true,
            });
        }
        self.changes
    }

    fn value<T: PartialEq + serde::Serialize>(
        &mut self,
        prefix: &str,
        field: &str,
        old: Option<&T>,
        new: Option<&T>,
    ) {
        if old == new {
            return;
        }
        let old = json_config_value(&old);
        let new = json_config_value(&new);
        // An unset optional field on a newly added or removed row stays unset.
        if old != new {
            let (impact, annotation) = (self.impact, self.annotation);
            self.changes.push(FieldChange {
                field: format!("{prefix}{field}").into(),
                old,
                new,
                impact: Some(impact),
                annotation,
                values_summarized: false,
            });
        }
    }

    fn name_only<T: PartialEq + ?Sized>(
        &mut self,
        prefix: &str,
        field: &str,
        old: Option<&T>,
        new: Option<&T>,
    ) {
        if old != new {
            let (impact, annotation) = (self.impact, self.annotation);
            self.changes.push(FieldChange {
                field: format!("{prefix}{field}").into(),
                old: serde_json::Value::Null,
                new: serde_json::Value::Null,
                impact: Some(impact),
                annotation,
                values_summarized: true,
            });
        }
    }
}

macro_rules! fields {
    ($diff:ident, $prefix:expr, $old:ident, $new:ident; $($method:ident $field:ident),+ $(,)?) => {
        $(
            $diff.$method(
                $prefix,
                stringify!($field),
                $old.map(|entry| &entry.$field),
                $new.map(|entry| &entry.$field),
            );
        )+
    };
}

fn changed_entries<'a, T: PartialEq>(
    old: &'a [T],
    new: &'a [T],
) -> impl Iterator<Item = (usize, Option<&'a T>, Option<&'a T>)> {
    (0..old.len().max(new.len()))
        .map(|i| (i, old.get(i), new.get(i)))
        .filter(|(_, a, b)| a != b)
}

pub(crate) fn rpki_restart_required_changes(
    old: Option<&RpkiConfig>,
    new: Option<&RpkiConfig>,
) -> Vec<FieldChange> {
    if old == new {
        return Vec::new();
    }
    let mut diff = SectionFields::restart_required();
    fields!(diff, "", old, new;
        value local_revalidation, value rank_by_validation, value max_records_per_cache, value max_records_total);
    let old_caches = old.map_or(&[][..], |r| r.cache_servers.as_slice());
    let new_caches = new.map_or(&[][..], |r| r.cache_servers.as_slice());
    for (i, old, new) in changed_entries(old_caches, new_caches) {
        let cache = format!("cache_servers[{i}].");
        fields!(diff, &cache, old, new;
            value address, value refresh_interval, value retry_interval,
            value expire_interval, value max_expire_interval);
        diff.name_only(
            &cache,
            "md5_password",
            old.and_then(|c| c.md5_password.as_deref()),
            new.and_then(|c| c.md5_password.as_deref()),
        );
        let old_keys = old
            .and_then(|c| c.tcp_ao.as_ref())
            .map_or(&[][..], |k| k.0.as_slice());
        let new_keys = new
            .and_then(|c| c.tcp_ao.as_ref())
            .map_or(&[][..], |k| k.0.as_slice());
        for (j, old, new) in changed_entries(old_keys, new_keys) {
            let key = format!("{cache}tcp_ao[{j}].");
            fields!(diff, &key, old, new;
                name_only key, value send_id, value recv_id, value algorithm,
                value preferred, value deprecated);
        }
    }
    diff.finish("[rpki]")
}

/// `[bmp]` is reload-applied: collectors are matched by configured address
/// text, so reordering the list changes nothing. Any collector change and any
/// `sys_name` / `sys_descr` change is live (the latter restarts every
/// collector's connection).
pub(crate) fn bmp_reload_changes(
    old: Option<&BmpConfig>,
    new: Option<&BmpConfig>,
) -> Vec<FieldChange> {
    fn sys_name(bmp: Option<&BmpConfig>) -> &str {
        match bmp {
            Some(bmp) if !bmp.sys_name.is_empty() => bmp.sys_name.as_str(),
            _ => DEFAULT_BMP_SYS_NAME,
        }
    }
    fn sys_descr(bmp: Option<&BmpConfig>) -> &str {
        bmp.map_or("", |bmp| bmp.sys_descr.as_str())
    }
    fn by_address(collectors: &[BmpCollector]) -> BTreeMap<&str, &BmpCollector> {
        collectors
            .iter()
            .map(|collector| (collector.address.as_str(), collector))
            .collect::<BTreeMap<_, _>>()
    }
    if old == new {
        return Vec::new();
    }
    let mut diff = SectionFields::reload_applied();
    diff.name_only("", "sys_name", Some(sys_name(old)), Some(sys_name(new)));
    diff.name_only("", "sys_descr", Some(sys_descr(old)), Some(sys_descr(new)));
    let old_collectors = old.map_or(&[][..], |bmp| bmp.collectors.as_slice());
    let new_collectors = new.map_or(&[][..], |bmp| bmp.collectors.as_slice());
    let old_by_address = by_address(old_collectors);
    let new_by_address = by_address(new_collectors);
    for address in old_by_address.keys().chain(
        new_by_address
            .keys()
            .filter(|address| !old_by_address.contains_key(*address)),
    ) {
        let old = old_by_address.get(address).copied();
        let new = new_by_address.get(address).copied();
        if old != new {
            let prefix = format!("collectors[{address}].");
            fields!(diff, &prefix, old, new;
                value address, value reconnect_interval, value monitor, value version,
                value on_identity_conflict);
        }
    }
    diff.changes
}

pub(crate) fn mrt_restart_required_changes(
    old: Option<&MrtConfig>,
    new: Option<&MrtConfig>,
) -> Vec<FieldChange> {
    if old == new {
        return Vec::new();
    }
    let mut diff = SectionFields::restart_required();
    fields!(diff, "", old, new;
        name_only output_dir, value dump_interval, value compress, name_only file_prefix,
        value max_files);
    diff.finish("[mrt]")
}
