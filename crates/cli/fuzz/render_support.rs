//! Shared support for `render_exchange`: raw/structured inputs, fixture mutation,
//! tempdir materialization + daemon load, and independent expected-value checks.
use rs_config_render::ixp_manager::{self, SchemaVersion};
use rs_config_render::ixp_manager_host::RenderBinding;
use rs_config_render::{Exit, Options};
use rustbgpd::config::{Config, RemoteAsn};
use serde_yaml::{Mapping, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Component, Path};

const MAX_INPUT: usize = 65_536;
const MAX_OPS: usize = 10;
const MAGIC: &[u8] = b"RSFG1";
const HANDLE: &str = "b2-rs1-lan1-ipv4";
const RUNTIME: &str = "/var/lib/rustbgpd/b2-rs1-lan1-ipv4";
const CONTEXT_FIXTURES: &[&str] = &[
    include_str!("../../../tools/rs-config-render/tests/fixtures/context-small.yml"),
    include_str!("../../../tools/rs-config-render/tests/fixtures/context-arouteserver-1.27.yml"),
    include_str!("../../../tests/interop/m90-differential/context.yml"),
    include_str!("../../../tests/interop/m90-differential/context-sectioned.yml"),
    include_str!("../../../tests/interop/m106-rs-white-list-control-differential/context.yml"),
    include_str!(
        "../../../tests/interop/m106-rs-white-list-control-differential/context-sectioned.yml"
    ),
    include_str!("../../../tests/interop/m107-rs-rfc8950-uniform-fleet/context.yml"),
    include_str!("../../../tests/interop/m107-rs-rfc8950-uniform-fleet/context-sectioned.yml"),
];
const IXP_FIXTURES: &[&str] = &[
    include_str!("../../../tools/rs-config-render/tests/fixtures/ixp-manager-v1-supported.json"),
    include_str!("../../../tools/rs-config-render/tests/fixtures/ixp-manager-v2-supported.json"),
    include_str!("../../../tools/rs-config-render/tests/fixtures/ixp-manager-v2-ui-filters.json"),
];
const STRINGS: &[&str] = &[
    "",
    "AS4242",
    "AS4242_bundle",
    "AS64500_1",
    "AS-EXAMPLE",
    "192.0.2.1",
    "192.0.2.0",
    "203.0.113.0",
    "2001:db8::1",
    "65500",
    "strict",
    "reject",
    "tag_and_reject",
    "shutdown",
    "warning",
    "block",
    "restart",
    "add",
    "replace",
    "0.0.0.0",
    "224.0.0.1",
    "::",
    "fe80::1",
    "::ffff:192.0.2.1",
    "line\nbreak",
    "\"quoted\" \\ \u{7f}",
];

#[derive(Clone, Copy)]
enum Mode {
    Context,
    Ixp,
}
fn fixtures(mode: Mode) -> &'static [&'static str] {
    match mode {
        Mode::Context => CONTEXT_FIXTURES,
        Mode::Ixp => IXP_FIXTURES,
    }
}
pub fn exercise(data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Some(payload) = data.strip_prefix(MAGIC) {
        structured(payload);
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if looks_ixp(text) {
        let expected = serde_yaml::from_str::<Value>(text).ok();
        run_ixp(data, expected.as_ref());
    } else {
        let expected = normalize_context(text);
        run_context(text, expected.as_ref());
    }
}
fn structured(payload: &[u8]) {
    let Some(&selector) = payload.first() else {
        return;
    };
    let mode = if selector & 1 == 1 {
        Mode::Ixp
    } else {
        Mode::Context
    };
    let Some(mut value) = base_tree(mode, usize::from(payload.get(1).copied().unwrap_or(0))) else {
        return;
    };
    mutate(mode, &mut value, payload.get(2..).unwrap_or(&[]));
    match mode {
        Mode::Context => {
            if let Ok(text) = serde_yaml::to_string(&value) {
                run_context(&text, Some(&value));
            }
        }
        Mode::Ixp => {
            if let Ok(bytes) = serde_json::to_vec(&value) {
                run_ixp(&bytes, Some(&value));
            }
        }
    }
}
fn base_tree(mode: Mode, index: usize) -> Option<Value> {
    let text = fixtures(mode)[index % fixtures(mode).len()];
    match mode {
        Mode::Context => normalize_context(text),
        Mode::Ixp => serde_yaml::from_str(text).ok(),
    }
}
fn looks_ixp(text: &str) -> bool {
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_str(text) else {
        return false;
    };
    obj.get("schema")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.contains("ixp-manager"))
        && obj.contains_key("router")
}
fn run_context(text: &str, expected: Option<&Value>) {
    let opts = Options {
        rtr_caches: vec!["127.0.0.1:3323".to_owned()],
        ..Options::default()
    };
    match rs_config_render::render(text, &opts) {
        Ok(rendered) => {
            let again = rs_config_render::render(text, &opts).expect("context render became Err");
            assert_eq!(
                rendered.files, again.files,
                "context files nondeterministic"
            );
            assert_eq!(
                rendered.warnings, again.warnings,
                "context warnings nondeterministic"
            );
            let (_dir, config) = materialize(&rendered.files);
            if let Some(expected) = expected {
                check_context(&rendered.files, expected, &config);
            }
        }
        Err(e) => assert_ne!(
            e.exit_code(),
            Exit::Success,
            "RenderError reported Success: {e:?}"
        ),
    }
}
fn run_ixp(bytes: &[u8], expected: Option<&Value>) {
    let binding = RenderBinding::new(HANDLE, Path::new(RUNTIME)).expect("valid binding");
    let v1 = expected.is_some_and(|v| {
        v.get("schema")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("/v1"))
    });
    let schema = if v1 {
        SchemaVersion::V1
    } else {
        SchemaVersion::V2
    };
    match ixp_manager::render_document(bytes, 300, &binding, schema) {
        Ok(candidate) => {
            let again = ixp_manager::render_document(bytes, 300, &binding, schema)
                .expect("IXP render became Err");
            assert_eq!(candidate.files, again.files, "IXP files nondeterministic");
            let (_dir, config) = materialize(&candidate.files);
            if let Some(expected) = expected {
                check_ixp(&candidate.files, expected, &config);
            }
        }
        Err(e) => assert_ne!(
            e.exit_code(),
            Exit::Success,
            "IXP error reported Success: {e:?}"
        ),
    }
}
fn materialize(files: &BTreeMap<String, String>) -> (tempfile::TempDir, Config) {
    let dir = tempfile::tempdir().expect("tempdir");
    for (relative, contents) in files {
        let path = Path::new(relative);
        assert!(
            !relative.is_empty() && !path.is_absolute(),
            "unsafe rendered path {relative:?}"
        );
        assert!(
            path.components().all(|p| matches!(p, Component::Normal(_))),
            "unsafe path {relative:?}"
        );
        let full = dir.path().join(path);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full, contents).unwrap();
    }
    let path = dir
        .path()
        .join("config.toml")
        .to_string_lossy()
        .into_owned();
    let config = Config::load_with_diagnostics(&path).unwrap_or_else(|e| {
        panic!(
            "rendered config failed to load: {e}\n--- config.toml ---\n{}",
            files.get("config.toml").map_or("", String::as_str)
        )
    });
    (dir, config)
}

// Sectioned-report normalization, independent of renderer internals.
fn is_heading(line: &str, next: Option<&str>) -> bool {
    let name = line.trim_end();
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && next.is_some_and(|u| {
            let u = u.trim_end();
            !u.is_empty() && u.len() == name.len() && u.bytes().all(|b| b == b'-')
        })
}
fn normalize_context(input: &str) -> Option<Value> {
    let lines: Vec<&str> = input.lines().collect();
    let sectioned = lines
        .iter()
        .position(|l| !l.trim().is_empty())
        .is_some_and(|i| is_heading(lines[i], lines.get(i + 1).copied()));
    if !sectioned {
        return serde_yaml::from_str(input).ok();
    }
    let mut root = Mapping::new();
    let mut i = 0;
    while i < lines.len() {
        if is_heading(lines[i], lines.get(i + 1).copied()) {
            let name = lines[i].trim_end();
            let (mut body, mut j) = (String::new(), i + 2);
            while j < lines.len() && !is_heading(lines[j], lines.get(j + 1).copied()) {
                body.push_str(lines[j]);
                body.push('\n');
                j += 1;
            }
            let mut parsed: Value = match serde_yaml::from_str(&body).ok()? {
                Value::Mapping(mut map) if map.len() == 1 && map.contains_key(name) => {
                    map.remove(name)?
                }
                other => other,
            };
            let internal = match name {
                "arin_whois_db_records" => "arin_whois_records",
                "registrobr_whois_db_records" => "registrobr_whois_records",
                other => other,
            };
            if internal == "irrdb_info"
                && let Value::Sequence(items) = parsed
            {
                let mut map = Mapping::new();
                for item in items {
                    map.insert(Value::String(item.get("id")?.as_str()?.to_owned()), item);
                }
                parsed = Value::Mapping(map);
            }
            root.insert(Value::String(internal.to_owned()), parsed);
            i = j;
        } else if lines[i].trim().is_empty() {
            i += 1;
        } else {
            return None;
        }
    }
    if let Some(clients) = root.get_mut("clients").and_then(Value::as_sequence_mut) {
        for client in clients {
            let Some(ids) = client
                .get_mut("cfg")
                .and_then(|v| v.get_mut("filtering"))
                .and_then(|v| v.get_mut("irrdb"))
                .and_then(Value::as_mapping_mut)
                .and_then(|irrdb| irrdb.get_mut("as_set_bundle_ids"))
            else {
                continue;
            };
            let current = match std::mem::replace(ids, Value::Null) {
                Value::Tagged(t) => t.value,
                o => o,
            };
            *ids = match current {
                Value::Mapping(set) => {
                    let mut keys: Vec<Value> = set.into_iter().map(|(k, _)| k).collect();
                    keys.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    Value::Sequence(keys)
                }
                other => other,
            };
        }
    }
    Some(Value::Mapping(root))
}

/// A prefix, its length, and the shortest and longest length it admits.
type Window = (IpAddr, u8, u8, u8);
struct CtxClient {
    id: String,
    asn: u32,
    ip: IpAddr,
    password: Option<String>,
    enforce_prefix: bool,
    enforce_origin: bool,
    prefixes: BTreeSet<Window>,
    origins: BTreeSet<u32>,
}
fn u32v(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}
fn u8v(v: &Value) -> Option<u8> {
    v.as_u64().and_then(|n| u8::try_from(n).ok())
}
fn opt_u8(v: Option<&Value>) -> Option<Option<u8>> {
    match v {
        None | Some(Value::Null) => Some(None),
        Some(v) => Some(Some(u8v(v)?)),
    }
}
fn asn_lit(v: &Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok();
    }
    let s = v.as_str()?;
    s.strip_prefix("AS").unwrap_or(s).parse().ok()
}
fn get_path<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().try_fold(v, |v, k| v.get(*k))
}
/// An arouteserver entry matches itself, or the lengths from `ge` to `le`,
/// where `max_length` (the family maximum) stands in for a missing `le`.
fn add_pref(v: &Value, longer: bool, out: &mut BTreeSet<Window>) -> Option<()> {
    let prefix: IpAddr = v.get("prefix")?.as_str()?.parse().ok()?;
    let length = u8v(v.get("length")?)?;
    let bits = if prefix.is_ipv4() { 32 } else { 128 };
    let exact = v.get("exact").and_then(Value::as_bool).unwrap_or(false);
    let ge = opt_u8(v.get("ge"))?.filter(|ge| *ge > length);
    let le = opt_u8(v.get("le"))?.or(opt_u8(v.get("max_length"))?);
    let (low, high) = match (longer, exact) {
        (true, _) => (length, bits),
        (false, true) => (length, length),
        (false, false) => {
            let open = if ge.is_some() { bits } else { length };
            (ge.unwrap_or(length), le.unwrap_or(open))
        }
    };
    out.insert((prefix, length, low, high));
    Some(())
}
/// One `prefix/length [ge N] [le N]` line of a rendered dataset.
fn dataset_window(line: &str) -> Window {
    let mut words = line.split_whitespace();
    let (prefix, length) = words.next().unwrap().split_once('/').expect("a prefix");
    let (prefix, length): (IpAddr, u8) = (prefix.parse().unwrap(), length.parse().unwrap());
    let (mut ge, mut le) = (None, None);
    while let Some(word) = words.next() {
        let bound = words.next().and_then(|bound| bound.parse().ok());
        match word {
            "ge" => ge = bound,
            "le" => le = bound,
            _ => panic!("unexpected {word:?} in {line:?}"),
        }
    }
    let bits = if prefix.is_ipv4() { 32 } else { 128 };
    let open = if ge.is_some() { bits } else { length };
    (prefix, length, ge.unwrap_or(length), le.unwrap_or(open))
}
fn add_prefs(v: Option<&Value>, longer: bool, out: &mut BTreeSet<Window>) -> Option<()> {
    match v {
        None | Some(Value::Null) => Some(()),
        Some(Value::Sequence(items)) => {
            for item in items {
                add_pref(item, longer, out)?;
            }
            Some(())
        }
        _ => None,
    }
}
fn add_asns(v: Option<&Value>, out: &mut BTreeSet<u32>) -> Option<()> {
    match v {
        None | Some(Value::Null) => Some(()),
        Some(Value::Sequence(items)) => {
            for item in items {
                out.insert(asn_lit(item)?);
            }
            Some(())
        }
        _ => None,
    }
}
fn context_expected(root: &Value) -> Option<Vec<CtxClient>> {
    let general = get_path(root, &["cfg", "filtering", "irrdb"]);
    let gp = general
        .and_then(|v| v.get("enforce_prefix_in_as_set"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let go = general
        .and_then(|v| v.get("enforce_origin_in_as_set"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let longer = general
        .and_then(|v| v.get("allow_longer_prefixes"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // YAML null reads as an empty list.
    let clients = match root.get("clients")? {
        Value::Null => &[][..],
        clients => clients.as_sequence()?,
    };
    let info = root.get("irrdb_info");
    let mut out = Vec::with_capacity(clients.len());
    for client in clients {
        let id = client.get("id")?.as_str()?.to_owned();
        let asn = u32v(client.get("asn")?)?;
        let ip = client.get("ip")?.as_str()?.parse::<IpAddr>().ok()?;
        let irrdb = get_path(client, &["cfg", "filtering", "irrdb"]);
        let ep = irrdb
            .and_then(|v| v.get("enforce_prefix_in_as_set"))
            .and_then(Value::as_bool)
            .unwrap_or(gp);
        let eo = irrdb
            .and_then(|v| v.get("enforce_origin_in_as_set"))
            .and_then(Value::as_bool)
            .unwrap_or(go);
        let ids = match irrdb.and_then(|v| v.get("as_set_bundle_ids")) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Sequence(xs)) => xs
                .iter()
                .map(|x| x.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()?,
            _ => return None,
        };
        let (mut prefixes, mut origins) = (BTreeSet::new(), BTreeSet::new());
        for bundle_id in ids {
            let bundle = info?.get(bundle_id.as_str())?;
            add_asns(bundle.get("asns"), &mut origins)?;
            add_prefs(bundle.get("prefixes"), longer, &mut prefixes)?;
        }
        add_prefs(
            irrdb.and_then(|v| v.get("white_list_pref")),
            longer,
            &mut prefixes,
        )?;
        add_asns(irrdb.and_then(|v| v.get("white_list_asn")), &mut origins)?;
        let password = match client.get("password") {
            None | Some(Value::Null) => None,
            Some(password) => Some(password.as_str()?.to_owned()).filter(|p| !p.is_empty()),
        };
        out.push(CtxClient {
            id,
            asn,
            ip,
            password,
            enforce_prefix: ep,
            enforce_origin: eo,
            prefixes,
            origins,
        });
    }
    Some(out)
}
fn check_context(files: &BTreeMap<String, String>, expected: &Value, config: &Config) {
    let rs_as = get_path(expected, &["cfg", "rs_as"])
        .and_then(u32v)
        .expect("numeric cfg.rs_as");
    assert_eq!(config.global.asn, rs_as, "global.asn != cfg.rs_as");
    let router_id = get_path(expected, &["cfg", "router_id"]);
    let router_id = router_id.and_then(|id| id.as_str().or_else(|| id.get(0)?.as_str()));
    assert_eq!(Some(config.global.router_id.as_str()), router_id);
    let clients = context_expected(expected).expect("a rendered context has readable members");
    let mut loaded = BTreeMap::<IpAddr, (RemoteAsn, Option<String>)>::new();
    for neighbor in config.neighbors.all() {
        let address = neighbor
            .address
            .parse::<IpAddr>()
            .expect("neighbor address");
        assert!(
            loaded
                .insert(
                    address,
                    (neighbor.remote_asn, neighbor.md5_password.clone())
                )
                .is_none(),
            "duplicate neighbor"
        );
    }
    let expected_addrs: BTreeSet<IpAddr> = clients.iter().map(|c| c.ip).collect();
    assert_eq!(
        loaded.keys().copied().collect::<BTreeSet<_>>(),
        expected_addrs,
        "neighbor set differs"
    );
    for client in &clients {
        let id = &client.id;
        assert_eq!(
            loaded.get(&client.ip),
            Some(&(RemoteAsn::Asn(client.asn), client.password.clone())),
            "neighbor for {id} differs"
        );
        let slug = id.to_lowercase().replace('_', "-");
        if client.enforce_prefix {
            let name = format!("datasets/client-{slug}-prefixes.list");
            let content = files.get(&name).unwrap_or_else(|| panic!("missing {name}"));
            let windows: BTreeSet<Window> = content
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(dataset_window)
                .collect();
            assert_eq!(windows, client.prefixes, "prefix dataset differs for {id}");
        }
        if client.enforce_origin {
            let name = format!("datasets/client-{slug}-origins.list");
            let content = files.get(&name).unwrap_or_else(|| panic!("missing {name}"));
            let parsed: BTreeSet<u32> = content
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    l.trim()
                        .parse::<u32>()
                        .unwrap_or_else(|e| panic!("bad origin {l:?}: {e}"))
                })
                .collect();
            assert_eq!(parsed, client.origins, "origin dataset differs for {id}");
        }
    }
}
struct IxpClient {
    vid: u64,
    asn: u32,
    address: IpAddr,
    irr: bool,
    origins: BTreeSet<u32>,
    prefixes: BTreeSet<String>,
}
fn ixp_expected(value: &Value) -> Option<(u32, Vec<IxpClient>)> {
    let (router_asn, min) = (
        u32v(value.get("router")?.get("asn")?)?,
        u8v(value.get("policy")?.get("minimum_prefix_length")?)?,
    );
    let mut clients = Vec::new();
    for client in value.get("clients")?.as_sequence()? {
        let vid = client.get("vlan_interface_id")?.as_u64()?;
        let asn = u32v(client.get("asn")?)?;
        let address = client.get("address")?.as_str()?.parse::<IpAddr>().ok()?;
        let (irr, more) = (
            client.get("irr_filter")?.as_bool()?,
            client.get("more_specifics")?.as_bool()?,
        );
        let origins: BTreeSet<u32> = client
            .get("origins")?
            .as_sequence()?
            .iter()
            .map(u32v)
            .collect::<Option<_>>()?;
        let mut prefixes = BTreeSet::new();
        if irr {
            for raw in client.get("prefixes")?.as_sequence()? {
                let prefix = raw.as_str()?;
                let length: u8 = prefix.rsplit_once('/')?.1.parse().ok()?;
                if more && length > min {
                    continue;
                }
                prefixes.insert(if more && length < min {
                    format!("{prefix} le {min}")
                } else {
                    prefix.to_owned()
                });
            }
        }
        clients.push(IxpClient {
            vid,
            asn,
            address,
            irr,
            origins,
            prefixes,
        });
    }
    Some((router_asn, clients))
}
fn check_ixp(files: &BTreeMap<String, String>, expected: &Value, config: &Config) {
    let (router_asn, clients) =
        ixp_expected(expected).expect("a rendered document has readable members");
    assert_eq!(
        config.global.asn, router_asn,
        "IXP global.asn != router.asn"
    );
    let neighbors: Vec<_> = config.neighbors.all().collect();
    assert_eq!(neighbors.len(), clients.len(), "IXP neighbor count differs");
    let mut loaded = BTreeMap::<IpAddr, RemoteAsn>::new();
    for neighbor in neighbors {
        let address = neighbor
            .address
            .parse::<IpAddr>()
            .expect("IXP neighbor address");
        assert!(
            loaded.insert(address, neighbor.remote_asn).is_none(),
            "duplicate IXP neighbor"
        );
    }
    for c in &clients {
        assert_eq!(
            loaded.get(&c.address),
            Some(&RemoteAsn::Asn(c.asn)),
            "IXP neighbor differs"
        );
        let (on, pn) = (
            format!("datasets/client-{}-origins.list", c.vid),
            format!("datasets/client-{}-prefixes.list", c.vid),
        );
        if c.irr {
            let origins: Vec<String> = c.origins.iter().map(u32::to_string).collect();
            let prefixes: Vec<&str> = c.prefixes.iter().map(String::as_str).collect();
            assert_eq!(
                files.get(&on).unwrap_or_else(|| panic!("missing {on}")),
                &format!("{}\n", origins.join("\n"))
            );
            assert_eq!(
                files.get(&pn).unwrap_or_else(|| panic!("missing {pn}")),
                &format!("{}\n", prefixes.join("\n"))
            );
        } else {
            assert!(
                !files.contains_key(&on) && !files.contains_key(&pn),
                "datasets for irr_filter=false client"
            );
        }
    }
}

#[derive(Clone, PartialEq)]
enum Step {
    Key(Value),
    Index(usize),
}
fn collect_paths(value: &Value, path: &mut Vec<Step>, out: &mut Vec<Vec<Step>>) {
    out.push(path.clone());
    match value {
        Value::Mapping(map) => {
            for (key, child) in map.iter() {
                path.push(Step::Key(key.clone()));
                collect_paths(child, path, out);
                path.pop();
            }
        }
        Value::Sequence(items) => {
            for (index, child) in items.iter().enumerate() {
                path.push(Step::Index(index));
                collect_paths(child, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}
fn all_paths(value: &Value) -> Vec<Vec<Step>> {
    let mut out = Vec::new();
    collect_paths(value, &mut Vec::new(), &mut out);
    out
}
fn get_at<'a>(mut value: &'a Value, path: &[Step]) -> Option<&'a Value> {
    for step in path {
        value = match step {
            Step::Key(key) => value.as_mapping()?.get(key)?,
            Step::Index(index) => value.as_sequence()?.get(*index)?,
        };
    }
    Some(value)
}
fn get_mut_at<'a>(mut value: &'a mut Value, path: &[Step]) -> Option<&'a mut Value> {
    for step in path {
        value = match step {
            Step::Key(key) => value.as_mapping_mut()?.get_mut(key)?,
            Step::Index(index) => value.as_sequence_mut()?.get_mut(*index)?,
        };
    }
    Some(value)
}
fn set_at(root: &mut Value, path: &[Step], replacement: Value) {
    let Some((last, parent_path)) = path.split_last() else {
        *root = replacement;
        return;
    };
    let Some(parent) = get_mut_at(root, parent_path) else {
        return;
    };
    match last {
        Step::Key(key) => {
            if let Some(map) = parent.as_mapping_mut() {
                map.insert(key.clone(), replacement);
            }
        }
        Step::Index(index) => {
            if let Some(items) = parent.as_sequence_mut()
                && let Some(slot) = items.get_mut(*index)
            {
                *slot = replacement;
            }
        }
    }
}
fn changed_scalar(old: Value, selector: usize) -> Value {
    match old {
        Value::Null => match selector % 3 {
            0 => Value::Number((selector as u64 % 70_000).into()),
            1 => Value::Bool(selector % 2 == 0),
            _ => Value::String(STRINGS[selector % STRINGS.len()].to_owned()),
        },
        Value::Bool(value) => Value::Bool(!value),
        Value::Number(number) => {
            let mut value = selector as u64 % 70_000;
            if number.as_u64() == Some(value) {
                value += 1;
            }
            Value::Number(value.into())
        }
        Value::String(text) => {
            let mut pick = STRINGS[selector % STRINGS.len()];
            if pick == text {
                pick = STRINGS[(selector + 1) % STRINGS.len()];
            }
            Value::String(pick.to_owned())
        }
        other => other,
    }
}
fn mutate(mode: Mode, root: &mut Value, ops: &[u8]) {
    for chunk in ops.as_chunks::<4>().0.iter().take(MAX_OPS) {
        let word = [chunk[0], chunk[1], chunk[2], chunk[3]];
        let first = usize::from(u16::from_le_bytes([word[1], word[2]]));
        let second = (usize::from(word[3]) << 8) | usize::from(word[0]);
        match word[0] % 5 {
            0 => {
                let paths = all_paths(root);
                let scalars: Vec<_> = paths
                    .iter()
                    .filter(|p| {
                        get_at(root, p).is_some_and(|v| {
                            matches!(
                                v,
                                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
                            )
                        })
                    })
                    .collect();
                if let Some(path) = scalars.get(first % scalars.len().max(1)) {
                    let old = get_at(root, path).cloned().unwrap_or(Value::Null);
                    set_at(root, path, changed_scalar(old, second));
                }
            }
            1 => {
                let paths = all_paths(root);
                let targets: Vec<_> = paths.iter().filter(|p| !p.is_empty()).collect();
                if targets.is_empty() {
                    continue;
                }
                let target = targets[first % targets.len()];
                let copied = if word[3] & 1 == 0 {
                    let sources: Vec<_> = paths
                        .iter()
                        .filter(|p| !p.is_empty() && !target.starts_with(p.as_slice()))
                        .collect();
                    sources
                        .get(second % sources.len().max(1))
                        .and_then(|src| get_at(root, src.as_slice()).cloned())
                } else if let Some(donor) = base_tree(mode, second % fixtures(mode).len()) {
                    let donor_paths = all_paths(&donor);
                    let sources: Vec<_> = donor_paths.iter().filter(|p| !p.is_empty()).collect();
                    sources
                        .get((first + second) % sources.len().max(1))
                        .and_then(|src| get_at(&donor, src.as_slice()).cloned())
                } else {
                    None
                };
                if let Some(copied) = copied {
                    set_at(root, target, copied);
                }
            }
            2 => {
                let paths = all_paths(root);
                let items: Vec<_> = paths.iter().filter(|p| !p.is_empty()).collect();
                if let Some(path) = items.get(first % items.len().max(1))
                    && let Some((last, parent)) = path.split_last()
                    && let Some(parent) = get_mut_at(root, parent)
                {
                    match last {
                        Step::Key(key) => {
                            if let Some(map) = parent.as_mapping_mut() {
                                map.shift_remove(key);
                            }
                        }
                        Step::Index(index) => {
                            if let Some(seq) = parent.as_sequence_mut()
                                && *index < seq.len()
                            {
                                seq.remove(*index);
                            }
                        }
                    }
                }
            }
            3 => {
                let paths = all_paths(root);
                let mut slots = Vec::new();
                for path in &paths {
                    if let Some(Value::Sequence(seq)) = get_at(root, path)
                        && seq.len() < 32
                    {
                        for index in 0..seq.len() {
                            slots.push((path, index));
                        }
                    }
                }
                if let Some((path, index)) = slots.get(first % slots.len().max(1))
                    && let Some(seq) = get_mut_at(root, path).and_then(Value::as_sequence_mut)
                    && *index < seq.len()
                {
                    let copy = seq[*index].clone();
                    seq.insert(*index + 1, copy);
                }
            }
            _ => {
                let paths = all_paths(root);
                let collections: Vec<_> = paths
                    .iter()
                    .filter(|p| {
                        matches!(get_at(root, p),
                    Some(Value::Mapping(m)) if m.len() >= 2)
                            || matches!(get_at(root, p),
                    Some(Value::Sequence(s)) if s.len() >= 2)
                    })
                    .collect();
                let Some(path) = collections.get(first % collections.len().max(1)) else {
                    continue;
                };
                let Some(node) = get_mut_at(root, path) else {
                    continue;
                };
                match node {
                    Value::Sequence(seq) if seq.len() >= 2 => {
                        let len = seq.len();
                        let l = second % len;
                        seq.swap(l, (l + 1 + first % (len - 1)) % len);
                    }
                    Value::Mapping(map) if map.len() >= 2 => {
                        let keys: Vec<Value> = map.iter().map(|(k, _)| k.clone()).collect();
                        let l = second % keys.len();
                        let r = (l + 1 + first % (keys.len() - 1)) % keys.len();
                        if let (Some(a), Some(b)) =
                            (map.get(&keys[l]).cloned(), map.get(&keys[r]).cloned())
                        {
                            map.insert(keys[l].clone(), b);
                            map.insert(keys[r].clone(), a);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
