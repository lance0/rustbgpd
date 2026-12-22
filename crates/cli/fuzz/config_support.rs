//! Shared helpers for the daemon configuration fuzz targets.

use rustbgpd::config::ConfigTransactionSectionClassification;

pub const MAX_INPUT: usize = 65_536;

const TELEMETRY_PATH_FIELDS: &[&str] = &[
    "token_file",
    "tls_cert_file",
    "tls_key_file",
    "tls_client_ca_file",
    "tls_client_crl_file",
];

const DIALOUT_PATH_FIELDS: &[&str] = &["tls_ca_file", "tls_cert_file", "tls_key_file"];

fn has_nonempty_array(table: &toml::value::Table, key: &str) -> bool {
    matches!(table.get(key), Some(toml::Value::Array(entries)) if !entries.is_empty())
}

fn has_nonempty_table(table: &toml::value::Table, key: &str) -> bool {
    matches!(table.get(key), Some(toml::Value::Table(entries)) if !entries.is_empty())
}

fn has_any_key(table: &toml::value::Table, keys: &[&str]) -> bool {
    keys.iter().any(|key| table.contains_key(*key))
}

/// True when a parsed document names a file/directory the loader would read.
/// The target has no include files; skip such inputs instead of touching the
/// host filesystem.
pub fn uses_external_files(source: &str) -> bool {
    let Ok(value) = toml::from_str::<toml::Value>(source) else {
        return false; // TOML parse fails before the loader can open any path.
    };
    let Some(root) = value.as_table() else {
        return false;
    };
    if let Some(policy) = root.get("policy").and_then(toml::Value::as_table) {
        if has_nonempty_array(policy, "rpol_files")
            || has_nonempty_array(policy, "rpol_roots")
            || has_nonempty_table(policy, "datasets")
        {
            return true;
        }
    }
    if let Some(telemetry) = root
        .get("global")
        .and_then(toml::Value::as_table)
        .and_then(|global| global.get("telemetry"))
        .and_then(toml::Value::as_table)
    {
        if telemetry
            .get("grpc_uds")
            .and_then(toml::Value::as_table)
            .is_some_and(|uds| uds.contains_key("token_file"))
        {
            return true;
        }
        if telemetry
            .get("grpc_tcp")
            .and_then(toml::Value::as_table)
            .is_some_and(|tcp| has_any_key(tcp, TELEMETRY_PATH_FIELDS))
        {
            return true;
        }
    }
    if let Some(targets) = root
        .get("gnmi_dialout")
        .and_then(toml::Value::as_table)
        .and_then(|dialout| dialout.get("targets"))
        .and_then(toml::Value::as_array)
    {
        if targets.iter().any(|target| {
            target
                .as_table()
                .is_some_and(|target| has_any_key(target, DIALOUT_PATH_FIELDS))
        }) {
            return true;
        }
    }
    false
}

/// Reverse every configured collection whose order is documented as
/// presentation-only: named BFD profiles, EVPN L2/L3 rows, and FIB tables.
pub fn reorder_order_independent(config: &mut rustbgpd::config::Config) {
    config.bfd_profiles.reverse();
    config.evpn_instances.reverse();
    config.evpn_ip_vrfs.reverse();
    config.fib_tables.reverse();
}

pub fn classification_key(
    classification: &ConfigTransactionSectionClassification,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    (
        classification.supported_sections.clone(),
        classification.unsupported_sections.clone(),
        classification.restart_required_sections.clone(),
    )
}

pub fn check_roundtrip(config: &rustbgpd::config::Config) {
    use rustbgpd::config::{Config, persisted_config_document_bounded};

    let mut persisted_source = config.clone();
    let document = persisted_config_document_bounded(&mut persisted_source)
        .expect("accepted config must persist through the daemon's own renderer");
    let reloaded = Config::load_toml_with_diagnostics(&document, "persisted-config.toml")
        .expect("the persisted document must reload through the daemon's loader");
    let mut expected = config.clone();
    let posture = config.rfc8212_posture();
    expected.config_epoch = Some(posture.config_epoch_effective);
    expected.global.ebgp_requires_policy = Some(posture.policy_effective);
    assert_eq!(
        reloaded, expected,
        "persisted config differs from the accepted config:\n{document}"
    );
    let mut reloaded_for_render = reloaded;
    let persisted_again = persisted_config_document_bounded(&mut reloaded_for_render)
        .expect("reloaded persisted config must persist again");
    assert_eq!(
        persisted_again, document,
        "persisted config is not a fixpoint:\n{document}"
    );
}
