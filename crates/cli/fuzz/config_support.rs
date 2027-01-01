//! Shared helpers for the daemon configuration fuzz targets.

use rustbgpd::config::{Config, ConfigTransactionSectionClassification, Neighbor};

pub const MAX_INPUT: usize = 65_536;

/// Checked-in example and test configurations used as structured-mutation
/// bases: every generated TOML document stays syntactically valid and reaches
/// the loader's cross-field rules instead of stopping at a parse error.
pub const CONFIG_BASES: &[&str] = &[
    include_str!("../../../examples/minimal/config.toml"),
    include_str!("../../../examples/ddos-mitigation/config.toml"),
    include_str!("../../../examples/evpn-vtep-leaf/config.toml"),
    include_str!("../../../examples/flowspec-controller/config.toml"),
    include_str!("../../../examples/hosting-provider/config.toml"),
    include_str!("../../../examples/linux-edge-fib/config.toml"),
    include_str!("../../../examples/route-collector/config.toml"),
    include_str!("../../../examples/route-reflector/config.toml"),
    include_str!("../../../examples/route-server/config.toml"),
    include_str!("../../../examples/rr-evpn-fabric/config.toml"),
    include_str!("../../../tests/fixtures/v1-stable/v0.60.0/route-server/config.toml"),
    include_str!("../../../tests/fixtures/v1-stable/v0.90.0/route-server/config.toml"),
];

pub fn structured_config(payload: &[u8]) -> String {
    let base = usize::from(payload.first().copied().unwrap_or(0)) % CONFIG_BASES.len();
    let rest = payload.get(1..).unwrap_or(&[]);
    crate::structured::mutate_toml(CONFIG_BASES[base], rest, CONFIG_BASES)
}

pub fn structured_pair(payload: &[u8]) -> (String, String) {
    let base_a = usize::from(payload.first().copied().unwrap_or(0)) % CONFIG_BASES.len();
    let base_b = usize::from(payload.get(1).copied().unwrap_or(0));
    let rest = payload.get(2..).unwrap_or(&[]);
    let middle = rest.len() / 2;
    let left = crate::structured::mutate_toml(CONFIG_BASES[base_a], &rest[..middle], CONFIG_BASES);
    // The upper half of the values starts from the first configuration, so
    // that a pair can differ in one setting alone.
    let base_b = if base_b < 128 {
        CONFIG_BASES[base_b % CONFIG_BASES.len()]
    } else {
        &left
    };
    let right = crate::structured::mutate_toml(base_b, &rest[middle..], CONFIG_BASES);
    (left, right)
}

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
    if let Some(policy) = root.get("policy").and_then(toml::Value::as_table)
        && (has_nonempty_array(policy, "rpol_files")
            || has_nonempty_array(policy, "rpol_roots")
            || has_nonempty_table(policy, "datasets"))
    {
        return true;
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
        && targets.iter().any(|target| {
            target
                .as_table()
                .is_some_and(|target| has_any_key(target, DIALOUT_PATH_FIELDS))
        })
    {
        return true;
    }
    false
}

/// Reverse every configured collection whose order is documented as
/// presentation-only: neighbors, named BFD profiles, BMP collectors, EVPN L2/L3
/// rows, and FIB tables.
pub fn reorder_order_independent(config: &mut Config) {
    config.bfd_profiles.reverse();
    if let Some(bmp) = &mut config.bmp {
        bmp.collectors.reverse();
    }
    config.evpn_instances.reverse();
    config.evpn_ip_vrfs.reverse();
    config.fib_tables.reverse();
    let mut interface_only = config.neighbors.interface_only().to_vec();
    config.neighbors.reverse();
    interface_only.reverse();
    set_interface_only(config, interface_only);
}

fn set_interface_only(config: &mut Config, rows: Vec<Neighbor>) {
    let addressed = config.neighbors.len();
    for (slot, row) in config.neighbors.all_mut().skip(addressed).zip(rows) {
        *slot = row;
    }
}

/// Give those collections one order and write out the defaults that a file can
/// also state explicitly, to compare what two configurations do.
pub fn normalize(config: &mut Config) {
    fn sort<T: std::fmt::Debug>(rows: &mut [T]) {
        rows.sort_by_cached_key(|row| format!("{row:?}"));
    }
    sort(&mut config.bfd_profiles);
    if let Some(bmp) = &mut config.bmp {
        sort(&mut bmp.collectors);
    }
    sort(&mut config.evpn_instances);
    sort(&mut config.evpn_ip_vrfs);
    sort(&mut config.fib_tables);
    let mut interface_only = config.neighbors.interface_only().to_vec();
    sort(&mut config.neighbors);
    sort(&mut interface_only);
    set_interface_only(config, interface_only);
    state_rfc8212_defaults(config);
    // Zero worker threads means unset.
    config.global.worker_threads = config.global.worker_threads.filter(|count| *count != 0);
}

fn state_rfc8212_defaults(config: &mut Config) {
    let posture = config.rfc8212_posture();
    config.config_epoch = Some(posture.config_epoch_effective);
    config.global.ebgp_requires_policy = Some(posture.policy_effective);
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

/// The string loader (API candidate path) and the on-disk loader the daemon
/// and `--check` share must accept the same self-contained documents and
/// produce the same effective configuration.
pub fn check_file_loader_parity(source: &str, from_string: &Result<Config, String>) {
    let dir = tempfile::tempdir().expect("create a private directory");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, source).expect("write fuzz config");
    let from_file = Config::load_with_diagnostics(path.to_str().expect("UTF-8 temp path"));
    match (from_string, &from_file) {
        (Ok(expected), Ok(actual)) => {
            let mut expected = expected.clone();
            let mut actual = actual.clone();
            expected.file_path = None;
            actual.file_path = None;
            expected.source_file_target = None;
            actual.source_file_target = None;
            assert_eq!(
                expected, actual,
                "string and file config loaders produced different configs:\n{source}"
            );
        }
        (Err(string_error), Err(file_error)) => {
            assert!(
                string_error.contains("error:") && file_error.contains("error:"),
                "both loaders rejected but diagnostics are empty:\n{string_error}\n{file_error}"
            );
        }
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => panic!(
            "string and file config loaders disagree on acceptance (other: {error}):\n{source}"
        ),
    }
}

pub fn check_roundtrip(config: &rustbgpd::config::Config) {
    use rustbgpd::config::{Config, persisted_config_document_bounded};

    let mut persisted_source = config.clone();
    let document = persisted_config_document_bounded(&mut persisted_source)
        .expect("accepted config must persist through the daemon's own renderer");
    let reloaded = Config::load_toml_with_diagnostics(&document, "persisted-config.toml")
        .expect("the persisted document must reload through the daemon's loader");
    let mut expected = config.clone();
    state_rfc8212_defaults(&mut expected);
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
