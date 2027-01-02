//! `GoBGP` TOML configuration structural frontend.
//!
//! Walks the parsed TOML value against an explicit whitelist of
//! consumed keys. Report a line only for a unique source match.

use super::{
    BfdAttachment, BfdProfile, BmpCollector, FamilyLimit, FamilySource, GENERIC_GUIDANCE, Group,
    ImportError, MaxPrefixAction, Model, Neighbor, RPOL_GUIDANCE, RpkiCache, Skip,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use toml::{Table, Value};

/// A note and the neighbors or servers that it applies to.
type Notes = BTreeMap<String, Vec<String>>;

const ADD_PATHS_GUIDANCE: &str = "set send, send_max and receive in [neighbors.add_path] by hand. \
    GoBGP takes the best send-max paths, then drops the ones export policy denies; send_max counts \
    only permitted paths. GoBGP sends none with send-max = 0, rustbgpd all";

/// Parse the supported structural configuration, recording unsupported keys.
///
/// # Errors
///
/// Returns [`ImportError::Parse`] if the input is not a valid TOML table.
pub fn parse(input: &str) -> Result<Model, ImportError> {
    // The error's `Display` echoes the source line, which may hold an
    // `auth-password`; report the line number and message instead.
    let value: toml::Value = toml::from_str(input).map_err(|e| {
        let line = e.span().map_or(String::new(), |span| {
            format!(
                "line {}: ",
                input
                    .get(..span.start)
                    .map_or(0, |head| head.matches('\n').count())
                    + 1
            )
        });
        ImportError::Parse(format!("{line}{}", e.message()))
    })?;
    let Some(root) = value.as_table() else {
        return Err(ImportError::Parse(
            "top level is not a TOML table".to_owned(),
        ));
    };

    let mut model = Model::default();
    let mut notes = Notes::new();
    for (key, val) in root {
        match key.as_str() {
            "global" => global(&mut model, input, val),
            "neighbors" => {
                if let Some(items) = val.as_array() {
                    for (idx, item) in items.iter().enumerate() {
                        neighbor(&mut model, input, idx, item, root, &mut notes);
                    }
                } else {
                    warn_wrong_type(
                        &mut model,
                        "neighbors",
                        val,
                        "an array",
                        "dropped — carry it over by hand if needed",
                    );
                }
            }
            "peer-groups" => {
                if let Some(items) = val.as_array() {
                    for item in items {
                        peer_group(&mut model, input, item);
                    }
                } else {
                    warn_wrong_type(
                        &mut model,
                        "peer-groups",
                        val,
                        "an array",
                        "dropped — carry it over by hand if needed",
                    );
                }
            }
            // GoBGP's zebra integration: rustbgpd exports to the kernel
            // directly via [[fib_tables]].
            "zebra" => skip_key(
                &mut model,
                input,
                key,
                key,
                "GoBGP zebra exports selected BGP routes to Zebra; rustbgpd [[fib_tables]] installs Loc-RIB best BGP routes into Linux tables with table_id, metric, preferred_sources (one IPv4/IPv6 source list per table), allowed_neighbors or allowed_peer_groups, max_routes and policy. redistribute-route-type-list, URL and import routes are not translated — carry over by hand",
            ),
            "policy-definitions" | "defined-sets" => {
                skip_key(&mut model, input, key, key, RPOL_GUIDANCE);
            }
            "bgp" if val.get("global").is_some() => skip_key(
                &mut model,
                input,
                "[bgp.global.config]",
                key,
                "the [bgp.*] wrapper is not supported; use top-level [global.config] and [[neighbors]]",
            ),
            "dynamic-neighbors" => skip_key(
                &mut model,
                input,
                "[[dynamic-neighbors]]",
                key,
                super::DYNAMIC_GUIDANCE,
            ),
            "vrfs" => skip_key(&mut model, input, key, key, super::VRF_GUIDANCE),
            "rpki-servers" => rpki_servers(&mut model, input, val, &mut notes),
            "bmp-servers" => bmp_servers(&mut model, input, val, &mut notes),
            _ => skip_key(&mut model, input, key, key, GENERIC_GUIDANCE),
        }
    }
    for (text, names) in notes {
        let names = names.join(", ");
        model.warnings.push(format!("{names}: {text}"));
    }
    warn_unused_groups(&mut model, root);
    Ok(model)
}

/// Neighbors carry `local_asn` and `bfd`, so a group without neighbors would lose them.
fn warn_unused_groups(model: &mut Model, root: &Table) {
    for group in tables(root.get("peer-groups")) {
        let name = config(group).and_then(|config| config.get("peer-group-name"));
        let used = tables(root.get("neighbors"))
            .filter_map(config)
            .any(|config| config.get("peer-group") == name);
        let sets = group.contains_key("bfd")
            || config(group).is_some_and(|config| config.contains_key("local-as"));
        if let Some(name) = name.and_then(Value::as_str)
            && sets
            && !used
        {
            model.warnings.push(format!(
                "peer group {name}: local-as and BFD go to each neighbor of a group, and this \
                 group has none; set local_asn and bfd by hand if dynamic neighbors need them"
            ));
        }
    }
}

fn tables(value: Option<&Value>) -> impl Iterator<Item = &Table> {
    let items = value.and_then(Value::as_array);
    items.into_iter().flatten().filter_map(Value::as_table)
}

fn config(item: &Table) -> Option<&Table> {
    item.get("config")?.as_table()
}

/// Address and `config` of each server. `GoBGP` takes numeric addresses only.
fn servers<'a>(
    model: &mut Model,
    source: &str,
    key: &str,
    value: &'a Value,
    default_port: u16,
) -> Vec<(String, &'a Table)> {
    let mut servers = Vec::new();
    let read = |config: &Table| {
        let address: IpAddr = config.get("address")?.as_str()?.parse().ok()?;
        let port = match config.get("port") {
            Some(port) => u16::try_from(as_u32(port)?).ok()?,
            None => 0,
        };
        let port = if port == 0 { default_port } else { port };
        Some(SocketAddr::new(address, port).to_string())
    };
    for (index, item) in value.as_array().into_iter().flatten().enumerate() {
        let config = item.get("config").and_then(Value::as_table);
        if let Some(config) = config
            && let Some(address) = read(config)
        {
            servers.push((address, config));
        } else {
            let stanza = format!("{key}[{index}]");
            let guidance = "needs a numeric address and a valid port; add the server by hand";
            skip_key(model, source, key, &stanza, guidance);
        }
    }
    if !value.is_array() {
        let tail = "dropped — carry it over by hand if needed";
        warn_wrong_type(model, key, value, "an array", tail);
    }
    servers
}

fn bmp_servers(model: &mut Model, source: &str, value: &Value, notes: &mut Notes) {
    for (address, config) in servers(model, source, "bmp-servers", value, 11_019) {
        let scope = format!("bmp-servers {address}");
        let policy = config.get("route-monitoring-policy");
        let monitor = match policy.map_or(Some("pre-policy"), Value::as_str) {
            Some("pre-policy" | "") => vec!["rib_in_pre"],
            Some("post-policy") => vec!["rib_in_post"],
            Some("local-rib") => vec!["loc_rib"],
            Some("all") => vec!["rib_in_pre", "rib_in_post", "loc_rib"],
            _ => {
                skip_key(
                    model,
                    source,
                    "route-monitoring-policy",
                    &format!("{scope}: route-monitoring-policy"),
                    "collector not emitted: GoBGP 4 sends no routes for `both` and knows only \
                     pre-policy, post-policy, local-rib and all besides; add [[bmp.collectors]] \
                     with the monitor views by hand",
                );
                continue;
            }
        };
        let seconds = config.get("statistics-timeout").and_then(as_u32);
        if seconds != Some(60) {
            let text = "rustbgpd sends BMP statistics every 60 seconds and has no setting for \
                        it; statistics-timeout is different here (GoBGP sends none by default)";
            notes
                .entry(text.to_owned())
                .or_default()
                .push(scope.clone());
        }
        for (key, value) in config {
            let guidance = match key.as_str() {
                "address" | "port" | "route-monitoring-policy" | "statistics-timeout" => continue,
                "route-mirroring-enabled" if value.as_bool() == Some(false) => continue,
                "route-mirroring-enabled" => "rustbgpd does not mirror BGP messages",
                "sys-name" | "sys-descr" => {
                    "set sys_name and sys_descr in [bmp] by hand; all collectors get the same"
                }
                _ => GENERIC_GUIDANCE,
            };
            skip_key(model, source, key, &format!("{scope}: {key}"), guidance);
        }
        if !model.bmp_collectors.iter().any(|c| c.address == address) {
            model.bmp_collectors.push(BmpCollector {
                address,
                monitor,
                reconnect_interval: 30,
            });
        }
    }
}

fn rpki_servers(model: &mut Model, source: &str, value: &Value, notes: &mut Notes) {
    for (address, config) in servers(model, source, "rpki-servers", value, 323) {
        let scope = format!("rpki-servers {address}");
        let lifetime = config.get("record-lifetime").and_then(Value::as_integer);
        let lifetime = lifetime.filter(|seconds| *seconds != 0).unwrap_or(3600);
        let text = format!(
            "GoBGP drops the records {lifetime} seconds (record-lifetime) after it lost the \
             cache. rustbgpd drops them expire_interval after the last complete update: 7200 \
             seconds, or what the cache sends. max_expire_interval can shorten this"
        );
        notes.entry(text).or_default().push(scope.clone());
        for key in config.keys() {
            let guidance = match key.as_str() {
                "address" | "port" | "record-lifetime" => continue,
                "refresh-time" | "hold-time" | "preference" => {
                    "GoBGP 4 does not use this value. rustbgpd has refresh_interval and \
                     retry_interval, and uses the records of all caches"
                }
                _ => GENERIC_GUIDANCE,
            };
            skip_key(model, source, key, &format!("{scope}: {key}"), guidance);
        }
        if !model.rpki_caches.iter().any(|c| c.address == address) {
            model.rpki_caches.push(RpkiCache {
                address,
                ..RpkiCache::default()
            });
        }
    }
}

/// BFD of a neighbor. `GoBGP` takes each key that it does not set from its peer group.
fn bfd(
    model: &mut Model,
    neighbor: &Value,
    group: Option<&Table>,
) -> Result<Option<BfdAttachment>, String> {
    let own = neighbor.get("bfd").and_then(|bfd| bfd.get("config"));
    let inherited = group.and_then(|group| group.get("bfd")?.get("config"));
    let mut config = Table::new();
    for table in [inherited, own].into_iter().flatten() {
        let table = table.as_table().ok_or("bfd.config is not a table")?;
        config.extend(table.clone());
    }
    let flag = |key| match config.get(key) {
        Some(value) => (value.as_bool()).ok_or_else(|| format!("bfd {key} is not a boolean")),
        None => Ok(false),
    };
    let number = |key, default| match config.get(key).map(as_u32) {
        Some(Some(0)) | None => Ok(default),
        Some(value) => value.ok_or_else(|| format!("bfd {key} is not a valid number")),
    };
    if !flag("enabled")? {
        return Ok(None);
    }
    let multihop = flag("multihop")?;
    let expected = if multihop { 4784 } else { 3784 };
    let port = number("port", expected)?;
    if port != expected {
        return Err(format!(
            "bfd port {port}: rustbgpd uses {expected} for this kind of BFD session and has no \
             setting for it"
        ));
    }
    // Microseconds in GoBGP.
    let interval = |key| {
        let micros = number(key, 1_000_000)?;
        let millis = (micros % 1000 == 0).then_some(micros / 1000);
        (millis.filter(|millis| *millis >= 100)).ok_or_else(|| {
            format!("bfd {key} {micros}: rustbgpd takes whole milliseconds, at least 100")
        })
    };
    let transmit = interval("desired-minimum-tx-interval")?;
    let receive = interval("required-minimum-receive")?;
    let multiplier = number("detection-multiplier", 3)?;
    let multiplier = (u8::try_from(multiplier).ok().filter(|value| *value >= 2))
        .ok_or_else(|| format!("bfd detection-multiplier {multiplier}: rustbgpd takes 2 to 255"))?;
    let profile = format!("gobgp-{transmit}-{receive}-{multiplier}");
    if !model.bfd_profiles.iter().any(|p| p.name == profile) {
        model.bfd_profiles.push(BfdProfile {
            name: profile.clone(),
            min_tx_interval: transmit,
            min_rx_interval: receive,
            multiplier,
        });
    }
    Ok(Some(BfdAttachment {
        profile,
        shutdown: false,
        multihop,
    }))
}

fn type_with_article(value: &toml::Value) -> String {
    let ty = value.type_str();
    let article = if matches!(ty, "array" | "integer") {
        "an"
    } else {
        "a"
    };
    format!("{article} {ty}")
}

/// Even a scalar can contain a misplaced password.
fn warn_wrong_type(
    model: &mut Model,
    field: &str,
    value: &toml::Value,
    expected: &str,
    tail: &str,
) {
    model.warnings.push(format!(
        "{field} is {}, expected {expected}; {tail} (value <redacted>)",
        type_with_article(value),
    ));
}

/// `as_str` with the drop made visible: a non-string value on a string
/// field becomes a report warning (exit 2) instead of vanishing.
fn string_field(model: &mut Model, field: &str, value: &toml::Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        Some(s.to_owned())
    } else {
        warn_wrong_type(
            model,
            field,
            value,
            "a string",
            "dropped — carry it over by hand if needed",
        );
        None
    }
}

fn as_u32(value: &toml::Value) -> Option<u32> {
    match value {
        toml::Value::Integer(n) => u32::try_from(*n).ok(),
        // gobgp's config dumper writes some integers as floats.
        toml::Value::Float(f)
            if f.is_finite() && f.fract() == 0.0 && *f >= 0.0 && *f <= f64::from(u32::MAX) =>
        {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "the match guard requires a finite integral value in the u32 range"
            )]
            let value = *f as u32;
            Some(value)
        }
        _ => None,
    }
}

/// `as_u32` with the drop made visible: a value that is present but
/// unusable becomes a report warning (exit 2) instead of vanishing.
fn u32_field(model: &mut Model, field: &str, value: &toml::Value) -> Option<u32> {
    let parsed = as_u32(value);
    if parsed.is_none() {
        if value.is_integer() || value.is_float() {
            model.warnings.push(format!(
                "{field} = {value} is not a valid u32 (0..=4294967295); dropped — carry it \
                 over by hand if needed"
            ));
        } else {
            warn_wrong_type(
                model,
                field,
                value,
                "a u32 (0..=4294967295)",
                "dropped — carry it over by hand if needed",
            );
        }
    }
    parsed
}

/// As `u32_field`, for fields rustbgpd bounds to u16 (`hold_time`).
fn u16_field(model: &mut Model, field: &str, value: &toml::Value) -> Option<u16> {
    let parsed = as_u32(value).and_then(|v| u16::try_from(v).ok());
    if parsed.is_none() {
        if value.is_integer() || value.is_float() {
            model.warnings.push(format!(
                "{field} = {value} is not a valid u16 (0..=65535); dropped — the rustbgpd \
                 default applies"
            ));
        } else {
            warn_wrong_type(
                model,
                field,
                value,
                "a u16 (0..=65535)",
                "dropped — the rustbgpd default applies",
            );
        }
    }
    parsed
}

/// 1-based source line for an unambiguous match.
fn line_of(source: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let mut matches = source.match_indices(needle);
    let (offset, _) = matches.next()?;
    matches
        .next()
        .is_none()
        .then(|| source[..offset].matches('\n').count() + 1)
}

fn skip_key(model: &mut Model, source: &str, needle: &str, stanza: &str, guidance: &str) {
    model.skips.push(Skip {
        line: line_of(source, needle),
        stanza: stanza.to_owned(),
        guidance: guidance.to_owned(),
    });
}

fn global(model: &mut Model, source: &str, value: &toml::Value) {
    let Some(table) = value.as_table() else {
        warn_wrong_type(
            model,
            "global",
            value,
            "a table",
            "dropped — carry it over by hand if needed",
        );
        return;
    };
    for (key, val) in table {
        match key.as_str() {
            "config" => {
                let Some(config) = val.as_table() else {
                    warn_wrong_type(
                        model,
                        "global.config",
                        val,
                        "a table",
                        "dropped — carry it over by hand if needed",
                    );
                    continue;
                };
                for (ckey, cval) in config {
                    match ckey.as_str() {
                        "as" => model.local_asn = u32_field(model, "global.config.as", cval),
                        "router-id" => {
                            model.router_id = string_field(model, "global.config.router-id", cval);
                        }
                        other => skip_key(
                            model,
                            source,
                            other,
                            &format!("global.config.{other}"),
                            GENERIC_GUIDANCE,
                        ),
                    }
                }
            }
            "apply-policy" => skip_key(
                model,
                source,
                "apply-policy",
                "global.apply-policy",
                RPOL_GUIDANCE,
            ),
            "rpki-servers" => skip_key(
                model,
                source,
                "rpki-servers",
                "global.rpki-servers",
                super::RPKI_GUIDANCE,
            ),
            "route-selection-options" => skip_key(
                model,
                source,
                "route-selection-options",
                "global.route-selection-options",
                "rustbgpd always compares AS path length, MED across neighboring ASes and router IDs \
                 on tied eBGP paths, and ignores IGP cost; set LOCAL_PREF in import policy where \
                 the source chose otherwise. [global.next_hop_tracking] withholds routes from listed \
                 next-hop ranges whose Linux main-table route disappears; it cannot map route-selection-options",
            ),
            other => skip_key(
                model,
                source,
                other,
                &format!("global.{other}"),
                GENERIC_GUIDANCE,
            ),
        }
    }
}

/// Shared shape of `[[neighbors]]` and `[[peer-groups]]` entries.
/// `header` is the TOML array name, used to line-locate nested skipped
/// tables (`[neighbors.apply-policy]` vs the global one).
#[derive(Default)]
struct Session {
    address: Option<String>,
    local_address: super::LocalAddress,
    group_name: Option<String>,
    remote_asn: Option<u32>,
    options: super::Options,
    route_reflector_client: Option<bool>,
    cluster_id: Option<String>,
    graceful_restart: Option<bool>,
    description: Option<String>,
    peer_group: Option<String>,
    hold_time: Option<u16>,
    keepalive: Option<u32>,
    families: Vec<String>,
    max_prefixes_ipv4_unicast: Option<u32>,
    max_prefixes_ipv6_unicast: Option<u32>,
    max_prefixes_ipv4_unlimited: bool,
    max_prefixes_ipv6_unlimited: bool,
    auth_present: bool,
    admin_down: Option<bool>,
    family_source: FamilySource,
    local_asn: Option<u32>,
}

const SECONDARY_ROUTE_GUIDANCE: &str = "review route_server_client on eBGP neighbors by hand; the importer does \
     not enable transparent route serving. GoBGP secondary-route affects path \
     hiding for route-server clients: review per_client_best = true (requires \
     route_server_client = true) or Add-Path send by hand, and set \
     rs_control_communities = false for transparent relay";

fn session(
    model: &mut Model,
    source: &str,
    header: &str,
    label: &str,
    value: &toml::Value,
) -> Session {
    let mut s = Session::default();
    let Some(table) = value.as_table() else {
        warn_wrong_type(
            model,
            label,
            value,
            "a table",
            "dropped — carry it over by hand if needed",
        );
        return s;
    };
    for (key, val) in table {
        match key.as_str() {
            "config" => session_config(model, source, header, label, val, &mut s),
            "transport" => transport(model, source, header, label, val, &mut s),
            "timers" => timers(model, source, label, val, &mut s),
            "graceful-restart" => {
                s.graceful_restart = val
                    .get("config")
                    .and_then(|config| config.get("enabled"))
                    .and_then(toml::Value::as_bool);
                if s.graceful_restart == Some(false)
                    && val.as_table().is_some_and(|t| t.len() == 1)
                    && val["config"].as_table().is_some_and(|t| t.len() == 1)
                {
                    continue;
                }
                skip_key(
                    model,
                    source,
                    &format!("[{header}.graceful-restart"),
                    &format!("{label}: graceful-restart"),
                    "only a boolean config.enabled maps to graceful_restart; GoBGP defaults \
                     restart time to the hold time and enables families separately. Check \
                     gr_restart_time (120s), helper mode and llgr_stale_time by hand",
                );
            }
            "afi-safis" => {
                if let Some(items) = val.as_array() {
                    for afi in items {
                        afi_safi(model, source, header, label, afi, &mut s);
                    }
                } else {
                    warn_wrong_type(
                        model,
                        &format!("{label}: afi-safis"),
                        val,
                        "an array",
                        "dropped — carry it over by hand if needed",
                    );
                }
            }
            "apply-policy" => skip_key(
                model,
                source,
                &format!("[{header}.apply-policy"),
                &format!("{label}: apply-policy"),
                RPOL_GUIDANCE,
            ),
            "bfd" => {} // read with the peer group's, see `bfd`
            "route-reflector" => route_reflector(model, source, label, val, &mut s),
            "as-path-options" => as_path_options(model, source, label, val, &mut s),
            "route-server" => {
                let enabled = |key: &str| {
                    val.get("config")
                        .and_then(|config| config.get(key))
                        .and_then(toml::Value::as_bool)
                        == Some(true)
                };
                model.route_server |= enabled("route-server-client");
                let guidance = if enabled("secondary-route") {
                    SECONDARY_ROUTE_GUIDANCE
                } else {
                    super::RS_GUIDANCE
                };
                skip_key(
                    model,
                    source,
                    &format!("[{header}.route-server"),
                    &format!("{label}: route-server"),
                    guidance,
                );
            }
            "add-paths" => skip_key(
                model,
                source,
                &format!("[{header}.add-paths"),
                &format!("{label}: add-paths"),
                ADD_PATHS_GUIDANCE,
            ),
            other => skip_key(
                model,
                source,
                other,
                &format!("{label}: {other}"),
                GENERIC_GUIDANCE,
            ),
        }
    }
    s
}

fn transport(
    model: &mut Model,
    source: &str,
    header: &str,
    label: &str,
    val: &toml::Value,
    s: &mut Session,
) {
    let config = val.get("config").and_then(toml::Value::as_table);
    let mut others = config.is_none() || val.as_table().is_some_and(|table| table.len() != 1);
    for (key, value) in config.into_iter().flatten() {
        let field = format!("{label}: transport.config.{key}");
        match key.as_str() {
            "local-address" => {
                if !s.local_address.set(value.as_str()) {
                    skip_key(model, source, key, &field, super::SOURCE_GUIDANCE);
                }
            }
            "remote-port" => {
                match as_u32(value)
                    .and_then(|port| NonZeroU16::try_from(u16::try_from(port).ok()?).ok())
                {
                    Some(port) => s.options.remote_port = Some(port.get()),
                    None => warn_wrong_type(
                        model,
                        &field,
                        value,
                        "a port from 1 to 65535",
                        "dropped — set remote_port by hand",
                    ),
                }
            }
            "passive-mode" => match value.as_bool() {
                Some(on) => s.options.passive = Some(on),
                None => warn_wrong_type(
                    model,
                    &field,
                    value,
                    "true or false",
                    "dropped — set passive by hand",
                ),
            },
            _ => others = true,
        }
    }
    if others {
        skip_key(
            model,
            source,
            &format!("[{header}.transport"),
            &format!("{label}: transport"),
            TRANSPORT_GUIDANCE,
        );
    }
}

/// The keys `transport` translates.
const TRANSPORT_GUIDANCE: &str = "only transport.config.local-address, remote-port and passive-mode \
     are translated; review other transport settings by hand";

fn session_config(
    model: &mut Model,
    source: &str,
    header: &str,
    label: &str,
    val: &toml::Value,
    s: &mut Session,
) {
    let Some(config) = val.as_table() else {
        warn_wrong_type(
            model,
            &format!("{label}: config"),
            val,
            "a table",
            "dropped — carry it over by hand if needed",
        );
        return;
    };
    for (ckey, cval) in config {
        match ckey.as_str() {
            "neighbor-address" if header == "peer-groups" => skip_key(
                model,
                source,
                "neighbor-address",
                &format!("{label}: config.neighbor-address"),
                "neighbor-address is not a peer-group field; not translated",
            ),
            "neighbor-address" => {
                s.address = string_field(model, &format!("{label}: config.neighbor-address"), cval);
            }
            "peer-group-name" if header == "neighbors" => skip_key(
                model,
                source,
                "peer-group-name",
                &format!("{label}: config.peer-group-name"),
                "peer-group-name is not a neighbor field; not translated",
            ),
            "peer-group-name" => {
                s.group_name =
                    string_field(model, &format!("{label}: config.peer-group-name"), cval);
            }
            "peer-as" => {
                s.remote_asn = u32_field(model, &format!("{label}: config.peer-as"), cval);
            }
            "local-as" => {
                s.local_asn = u32_field(model, &format!("{label}: config.local-as"), cval);
            }
            "vrf" if cval.as_str() == Some("") => {}
            "description" => {
                s.description = string_field(model, &format!("{label}: config.description"), cval);
            }
            "peer-group" if header == "peer-groups" => skip_key(
                model,
                source,
                "peer-group",
                &format!("{label}: config.peer-group"),
                "peer-group is not a peer-group field; not translated",
            ),
            "peer-group" => {
                s.peer_group = string_field(model, &format!("{label}: config.peer-group"), cval);
            }
            "auth-password" => match cval.as_str() {
                Some(p) => s.auth_present = !p.is_empty(),
                None => warn_wrong_type(
                    model,
                    &format!("{label}: config.auth-password"),
                    cval,
                    "a string",
                    "ignored — set md5_password manually if TCP MD5/auth is required",
                ),
            },
            "admin-down" => match cval.as_bool() {
                Some(admin_down) => s.admin_down = Some(admin_down),
                None => warn_wrong_type(
                    model,
                    &format!("{label}: config.admin-down"),
                    cval,
                    "a boolean",
                    "dropped — set admin_down by hand if the session must stay down",
                ),
            },
            "remove-private-as" => skip_key(
                model,
                source,
                "remove-private-as",
                &format!("{label}: config.remove-private-as"),
                "set remove_private_as to \"all\" or \"replace\" by hand; like GoBGP, rustbgpd \
                 leaves route-server clients alone",
            ),
            "send-software-version" if cval.as_bool() == Some(false) => {}
            "send-software-version" => skip_key(
                model,
                source,
                "send-software-version",
                &format!("{label}: config.send-software-version"),
                "rustbgpd does not send this capability",
            ),
            other => skip_key(
                model,
                source,
                other,
                &format!("{label}: config.{other}"),
                GENERIC_GUIDANCE,
            ),
        }
    }
}

fn as_path_options(
    model: &mut Model,
    source: &str,
    label: &str,
    value: &toml::Value,
    s: &mut Session,
) {
    let label = format!("{label}: as-path-options");
    let dropped = "dropped — set allow_own_as by hand";
    let Some(config) = value.get("config").and_then(toml::Value::as_table) else {
        return skip_key(model, source, "as-path-options", &label, GENERIC_GUIDANCE);
    };
    for (key, val) in config {
        let field = format!("{label}.config.{key}");
        match key.as_str() {
            "allow-own-as" => match as_u32(val).and_then(|times| u8::try_from(times).ok()) {
                Some(times) if times <= 10 => s.options.allow_own_as = Some(times),
                _ => warn_wrong_type(model, &field, val, "a number from 0 to 10", dropped),
            },
            "replace-peer-as" => match val.as_bool() {
                Some(on) => s.options.as_override = Some(on),
                None => warn_wrong_type(
                    model,
                    &field,
                    val,
                    "true or false",
                    "dropped — set as_override by hand",
                ),
            },
            _ => skip_key(model, source, key, &field, GENERIC_GUIDANCE),
        }
    }
}

fn route_reflector(
    model: &mut Model,
    source: &str,
    label: &str,
    value: &toml::Value,
    s: &mut Session,
) {
    let label = format!("{label}: route-reflector");
    let dropped = "dropped — set route_reflector_client and [global] cluster_id by hand";
    let Some(table) = value.as_table() else {
        return warn_wrong_type(model, &label, value, "a table", dropped);
    };
    for (section, val) in table {
        let field = format!("{label}.{section}");
        if section != "config" {
            skip_key(model, source, section, &field, GENERIC_GUIDANCE);
            continue;
        }
        let Some(config) = val.as_table() else {
            warn_wrong_type(model, &field, val, "a table", dropped);
            continue;
        };
        for (key, val) in config {
            let field = format!("{field}.{key}");
            match key.as_str() {
                "route-reflector-client" => {
                    s.route_reflector_client = val.as_bool();
                    if s.route_reflector_client.is_none() {
                        warn_wrong_type(model, &field, val, "a boolean", dropped);
                    }
                }
                "route-reflector-cluster-id" => {
                    s.cluster_id = string_field(model, &field, val);
                }
                _ => skip_key(model, source, key, &field, GENERIC_GUIDANCE),
            }
        }
    }
}

fn timers(model: &mut Model, source: &str, label: &str, value: &toml::Value, s: &mut Session) {
    let Some(table) = value.as_table() else {
        warn_wrong_type(
            model,
            &format!("{label}: timers"),
            value,
            "a table",
            "dropped — carry it over by hand if needed",
        );
        return;
    };
    for (section, sval) in table {
        if section != "config" {
            skip_key(
                model,
                source,
                section,
                &format!("{label}: timers.{section}"),
                GENERIC_GUIDANCE,
            );
            continue;
        }
        let Some(config) = sval.as_table() else {
            warn_wrong_type(
                model,
                &format!("{label}: timers.config"),
                sval,
                "a table",
                "dropped — carry it over by hand if needed",
            );
            continue;
        };
        let keepalive = config.get("keepalive-interval").and_then(|v| {
            u32_field(
                model,
                &format!("{label}: timers.config.keepalive-interval"),
                v,
            )
        });
        for (tkey, tval) in config {
            match tkey.as_str() {
                "hold-time" => {
                    s.hold_time =
                        u16_field(model, &format!("{label}: timers.config.hold-time"), tval);
                    if s.hold_time == Some(0) {
                        // An explicit zero also overrides a nonzero group hold.
                        s.hold_time = Some(90);
                        model.warnings.push(format!(
                            "{label}: timers.config.hold-time = 0 offers 90 seconds in GoBGP \
                             4.12.0; emitted hold_time = 90. Verify the source OPEN before \
                             cutover: hold_time = 0 disables BGP timers in rustbgpd"
                        ));
                    }
                }
                "connect-retry" => {
                    if !(s.options).set_connect_retry_time(as_u32(tval), &mut model.warnings) {
                        warn_wrong_type(
                            model,
                            &format!("{label}: timers.config.connect-retry"),
                            tval,
                            "a number of seconds",
                            "dropped — set connect_retry_time by hand",
                        );
                    }
                }
                // GoBGP 4.12.0 reads the advertisement interval but never applies it.
                "keepalive-interval" | "minimum-advertisement-interval" => {}
                other => skip_key(
                    model,
                    source,
                    other,
                    &format!("{label}: timers.config.{other}"),
                    GENERIC_GUIDANCE,
                ),
            }
        }
        if let Some(keepalive) = keepalive {
            s.keepalive = Some(keepalive);
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch table keeps one GoBGP AFI-SAFI entry together"
)]
fn afi_safi(
    model: &mut Model,
    source: &str,
    header: &str,
    label: &str,
    value: &toml::Value,
    s: &mut Session,
) {
    let Some(table) = value.as_table() else {
        warn_wrong_type(
            model,
            &format!("{label}: afi-safis entry"),
            value,
            "a table",
            "skipped",
        );
        return;
    };
    let Some(config_val) = table.get("config") else {
        s.mark_unsupported_family();
        skip_key(
            model,
            source,
            "afi-safis",
            &format!("{label}: afi-safi (missing config)"),
            "address family outside the structural subset (ipv4/ipv6 unicast only)",
        );
        return;
    };
    let Some(config) = config_val.as_table() else {
        s.mark_unsupported_family();
        warn_wrong_type(
            model,
            &format!("{label}: afi-safi.config"),
            config_val,
            "a table",
            "skipped",
        );
        return;
    };
    let Some(name_val) = config.get("afi-safi-name") else {
        s.mark_unsupported_family();
        skip_key(
            model,
            source,
            "afi-safis",
            &format!("{label}: afi-safi (missing afi-safi-name)"),
            "address family outside the structural subset (ipv4/ipv6 unicast only)",
        );
        return;
    };
    let Some(name) = name_val.as_str() else {
        s.mark_unsupported_family();
        warn_wrong_type(
            model,
            &format!("{label}: afi-safi.config.afi-safi-name"),
            name_val,
            "a string",
            "skipped",
        );
        return;
    };
    let (family, ipv6) = match name {
        "ipv4-unicast" => ("ipv4_unicast", false),
        "ipv6-unicast" => ("ipv6_unicast", true),
        other => {
            s.mark_unsupported_family();
            let guidance = if other == "rtc" {
                "add \"rtc\" to families by hand. GoBGP also withholds ordinary unicast from a \
                 peer without RTC interest; rustbgpd limits only VPN and EVPN routes, so use \
                 export policy for unicast"
            } else {
                "address family outside the structural subset (ipv4/ipv6 unicast only)"
            };
            skip_key(
                model,
                source,
                other,
                &format!("{label}: afi-safi {other}"),
                guidance,
            );
            return;
        }
    };
    s.families.push(family.to_owned());
    s.family_source = FamilySource::Supported;
    afi_safi_config_extras(model, source, label, name, family, config);

    for (key, val) in table {
        match key.as_str() {
            "config" => {}
            "prefix-limit" => prefix_limit(model, source, label, name, ipv6, val, s),
            "apply-policy" => {
                let needle = format!("[{header}.afi-safis.apply-policy");
                let line = line_of(source, &needle).or_else(|| line_of(source, "apply-policy"));
                model.skips.push(Skip {
                    line,
                    stanza: format!("{label}: afi-safi {name}: apply-policy"),
                    guidance: RPOL_GUIDANCE.to_owned(),
                });
            }
            "add-paths" => skip_key(
                model,
                source,
                "add-paths",
                &format!("{label}: afi-safi {name}: add-paths"),
                ADD_PATHS_GUIDANCE,
            ),
            "long-lived-graceful-restart" => skip_key(
                model,
                source,
                "long-lived-graceful-restart",
                &format!("{label}: afi-safi {name}: long-lived-graceful-restart"),
                "rustbgpd offers no LLGR unless llgr_stale_time > 0; set it by hand to keep routes \
                 beyond the restart time",
            ),
            other => skip_key(
                model,
                source,
                other,
                &format!("{label}: afi-safi {name}: {other}"),
                GENERIC_GUIDANCE,
            ),
        }
    }
}

fn afi_safi_config_extras(
    model: &mut Model,
    source: &str,
    label: &str,
    name: &str,
    family: &str,
    config: &toml::map::Map<String, toml::Value>,
) {
    for (ckey, cval) in config {
        match ckey.as_str() {
            "afi-safi-name" => {}
            "enabled" => match cval.as_bool() {
                // GoBGP defaults `enabled` to true when omitted.
                Some(true) => {}
                // GoBGP v4.x still advertises the AFI-SAFI in OPEN even when
                // `enabled = false`, while OpenConfig marks it disabled.
                Some(false) => model.warnings.push(format!(
                    "{label}: afi-safi {name}: config.enabled = false is not translated \
                     (GoBGP still advertises the family in OPEN even when enabled = false); \
                     emitted with `{family}` — review `families` by hand"
                )),
                None => warn_wrong_type(
                    model,
                    &format!("{label}: afi-safi {name}: config.enabled"),
                    cval,
                    "a boolean",
                    "ignored — review `families` by hand",
                ),
            },
            other => skip_key(
                model,
                source,
                other,
                &format!("{label}: afi-safi {name}: config.{other}"),
                GENERIC_GUIDANCE,
            ),
        }
    }
}

fn prefix_limit(
    model: &mut Model,
    source: &str,
    label: &str,
    afi_name: &str,
    ipv6: bool,
    value: &toml::Value,
    s: &mut Session,
) {
    let Some(table) = value.as_table() else {
        warn_wrong_type(
            model,
            &format!("{label}: afi-safi {afi_name}: prefix-limit"),
            value,
            "a table",
            "dropped — carry it over by hand if needed",
        );
        return;
    };
    for (section, sval) in table {
        if section != "config" {
            skip_key(
                model,
                source,
                section,
                &format!("{label}: afi-safi {afi_name}: prefix-limit.{section}"),
                GENERIC_GUIDANCE,
            );
            continue;
        }
        let Some(config) = sval.as_table() else {
            warn_wrong_type(
                model,
                &format!("{label}: afi-safi {afi_name}: prefix-limit.config"),
                sval,
                "a table",
                "dropped — carry it over by hand if needed",
            );
            continue;
        };
        for (ckey, cval) in config {
            match ckey.as_str() {
                "max-prefixes" => {
                    if let Some(limit) =
                        u32_field(model, &format!("{label}: prefix-limit max-prefixes"), cval)
                    {
                        if ipv6 {
                            if limit == 0 {
                                s.max_prefixes_ipv6_unlimited = true;
                                s.max_prefixes_ipv6_unicast = None;
                            } else {
                                s.max_prefixes_ipv6_unlimited = false;
                                s.max_prefixes_ipv6_unicast = Some(limit);
                            }
                        } else if limit == 0 {
                            s.max_prefixes_ipv4_unlimited = true;
                            s.max_prefixes_ipv4_unicast = None;
                        } else {
                            s.max_prefixes_ipv4_unlimited = false;
                            s.max_prefixes_ipv4_unicast = Some(limit);
                        }
                    }
                }
                "restart-timer" => skip_key(
                    model,
                    source,
                    "restart-timer",
                    &format!("{label}: afi-safi {afi_name}: prefix-limit.config.restart-timer"),
                    "GoBGP 4.12.0 ignores this value and keeps the peer down after a prefix-limit \
                     shutdown, as rustbgpd does; set max_prefix_restart_seconds by hand if you \
                     want a retry",
                ),
                "shutdown-threshold-pct" => skip_key(
                    model,
                    source,
                    "shutdown-threshold-pct",
                    &format!(
                        "{label}: afi-safi {afi_name}: prefix-limit.config.shutdown-threshold-pct"
                    ),
                    "prefix-limit warning threshold: set `max_prefix_warning_percent` by hand if \
                     wanted",
                ),
                other => skip_key(
                    model,
                    source,
                    other,
                    &format!("{label}: afi-safi {afi_name}: prefix-limit.config.{other}"),
                    GENERIC_GUIDANCE,
                ),
            }
        }
    }
}

impl Session {
    fn mark_unsupported_family(&mut self) {
        if self.family_source != FamilySource::Supported {
            self.family_source = FamilySource::UnsupportedOnly;
        }
    }

    fn has_only_unsupported_families(&self) -> bool {
        self.family_source == FamilySource::UnsupportedOnly && self.families.is_empty()
    }
}

fn neighbor(
    model: &mut Model,
    source: &str,
    idx: usize,
    value: &toml::Value,
    root: &Table,
    notes: &mut Notes,
) {
    let address_label = value
        .get("config")
        .and_then(|c| c.get("neighbor-address"))
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let label = format!("neighbors[{idx}] ({address_label})");
    let vrf = value.get("config").and_then(|config| config.get("vrf"));
    if vrf.is_some_and(|vrf| vrf.as_str() != Some("")) {
        let stanza = format!("{label}: session in a VRF");
        skip_key(model, source, address_label, &stanza, super::VRF_GUIDANCE);
        return;
    }
    let s = session(model, source, "neighbors", &label, value);
    let only_unsupported = s.has_only_unsupported_families();
    let Some(address) = s.address else {
        model.skips.push(Skip {
            line: None,
            stanza: label,
            guidance: "entry has no neighbor-address; not translated".to_owned(),
        });
        return;
    };
    let group = s.peer_group.as_deref().and_then(|name| {
        tables(root.get("peer-groups")).find(|group| {
            config(group).and_then(|config| config.get("peer-group-name")?.as_str()) == Some(name)
        })
    });
    let bfd = bfd(model, value, group).unwrap_or_else(|reason| {
        let text = format!("{reason}; emitted without bfd. Add [[bfd_profiles]] and bfd by hand");
        notes.entry(text).or_default().push(address.clone());
        None
    });
    if bfd.as_ref().is_some_and(|bfd| bfd.multihop) {
        let text = "multihop BFD: unlike GoBGP, rustbgpd does not limit the hops that a received \
                    BFD packet took";
        notes
            .entry(text.to_owned())
            .or_default()
            .push(address.clone());
    }
    if only_unsupported {
        model.warnings.push(format!(
            "{label}: source afi-safis name no supported ipv4-unicast/ipv6-unicast family; \
             rustbgpd enables default families (or peer-group families) when `families` is \
             omitted — activate the intended families or remove the neighbor by hand"
        ));
    }
    model.neighbors.push(Neighbor {
        source_line: line_of(source, &address).unwrap_or(0),
        address,
        remote_asn: s.remote_asn.map(super::RemoteAsn::Number),
        local_asn: s.local_asn,
        local_asn_mode: None,
        options: s.options,
        local_address: s.local_address,
        route_reflector_client: s.route_reflector_client,
        cluster_id: s.cluster_id,
        graceful_restart: s.graceful_restart,
        bird_communities: super::bird::Communities::default(),
        description: s.description,
        peer_group: s.peer_group,
        hold_time: s.hold_time,
        keepalive: s.keepalive,
        max_prefixes_ipv4_unlimited: s.max_prefixes_ipv4_unlimited,
        max_prefixes_ipv6_unlimited: s.max_prefixes_ipv6_unlimited,
        families: s.families,
        family_source: s.family_source,
        source_name: None,
        ipv4_limit: s.max_prefixes_ipv4_unicast.map(|limit| FamilyLimit {
            limit,
            line: 0,
            action: Some(MaxPrefixAction::Shutdown),
            note: None,
        }),
        ipv6_limit: s.max_prefixes_ipv6_unicast.map(|limit| FamilyLimit {
            limit,
            line: 0,
            action: Some(MaxPrefixAction::Shutdown),
            note: None,
        }),
        max_prefix_action: None,
        auth_present: s.auth_present,
        admin_down: s.admin_down,
        admin_down_reason: None,
        bfd,
    });
}

fn peer_group(model: &mut Model, source: &str, value: &toml::Value) {
    let name_label = value
        .get("config")
        .and_then(|c| c.get("peer-group-name"))
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let label = format!("peer-groups ({name_label})");
    let s = session(model, source, "peer-groups", &label, value);
    let only_unsupported = s.has_only_unsupported_families();
    if s.description.is_some() {
        model.warnings.push(format!(
            "{label}: config.description is not translated for peer groups"
        ));
    }
    let Some(name) = s.group_name else {
        model.skips.push(Skip {
            line: None,
            stanza: label,
            guidance: "entry has no peer-group-name; not translated".to_owned(),
        });
        return;
    };
    if only_unsupported {
        model.warnings.push(format!(
            "{label}: source afi-safis name no supported ipv4-unicast/ipv6-unicast family; \
             rustbgpd enables default families when `families` is omitted — activate the intended \
             families or remove the peer group by hand"
        ));
    }
    model.groups.push(Group {
        name,
        parent_group: None,
        remote_asn: s.remote_asn.map(super::RemoteAsn::Number),
        local_asn: s.local_asn,
        local_asn_mode: None,
        options: s.options,
        local_address: s.local_address,
        route_reflector_client: s.route_reflector_client,
        cluster_id: s.cluster_id,
        graceful_restart: s.graceful_restart,
        bird_communities: super::bird::Communities::default(),
        hold_time: s.hold_time,
        keepalive: s.keepalive,
        families: s.families,
        family_source: s.family_source,
        omit_families: false,
        omit_local_address: false,
        ipv4_limit: s.max_prefixes_ipv4_unicast.map(|limit| FamilyLimit {
            limit,
            line: 0,
            action: Some(MaxPrefixAction::Shutdown),
            note: None,
        }),
        ipv6_limit: s.max_prefixes_ipv6_unicast.map(|limit| FamilyLimit {
            limit,
            line: 0,
            action: Some(MaxPrefixAction::Shutdown),
            note: None,
        }),
        max_prefix_action: None,
        auth_present: s.auth_present,
        admin_down: s.admin_down,
        admin_down_reason: None,
    });
}
