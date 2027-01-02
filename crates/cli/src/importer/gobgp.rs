//! `GoBGP` TOML configuration structural frontend.
//!
//! Walks the parsed TOML value against an explicit whitelist of
//! consumed keys. Report a line only for a unique source match.

use super::{
    FamilyLimit, FamilySource, GENERIC_GUIDANCE, Group, ImportError, MaxPrefixAction, Model,
    Neighbor, RPOL_GUIDANCE, Skip,
};
use std::num::NonZeroU16;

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
    for (key, val) in root {
        match key.as_str() {
            "global" => global(&mut model, input, val),
            "neighbors" => {
                if let Some(items) = val.as_array() {
                    for (idx, item) in items.iter().enumerate() {
                        neighbor(&mut model, input, idx, item);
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
            "rpki-servers" => skip_key(&mut model, input, key, key, super::RPKI_GUIDANCE),
            "bmp-servers" => skip_key(
                &mut model,
                input,
                key,
                key,
                "GoBGP BMP servers are not mapped automatically: configure [bmp] and [[bmp.collectors]] with numeric address IP:port and monitor views (rib_in_pre, rib_in_post, rib_out_post, loc_rib) by hand; statistics-timeout is fixed at 60 seconds and route mirroring is unsupported",
            ),
            _ => skip_key(&mut model, input, key, key, GENERIC_GUIDANCE),
        }
    }
    Ok(model)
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
}

const SECONDARY_ROUTE_GUIDANCE: &str = "review route_server_client on eBGP neighbors by hand; the importer does \
     not enable transparent route serving. GoBGP secondary-route affects path \
     hiding for route-server clients: review per_client_best = true (requires \
     route_server_client = true) or Add-Path send by hand, and set \
     rs_control_communities = false for transparent relay";

#[expect(
    clippy::too_many_lines,
    reason = "one session dispatcher keeps neighbor and peer-group mapping together"
)]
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
            "bfd" => skip_key(
                model,
                source,
                "bfd",
                &format!("{label}: bfd"),
                "GoBGP BFD settings are not mapped automatically: define [[bfd_profiles]] in milliseconds (GoBGP uses microseconds; its defaults are 1000 ms and multiplier 3) and attach bfd = { profile = ..., multihop = ... } per neighbor or group; check peer-group timer inheritance by hand",
            ),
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

#[expect(
    clippy::too_many_lines,
    reason = "one config dispatcher keeps the neighbor and peer-group field mapping visible"
)]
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
            "local-as" => skip_key(
                model,
                source,
                "local-as",
                &format!("{label}: config.local-as"),
                "GoBGP local-as is not mapped automatically: set local_asn and local_asn_mode (replace) by hand; rustbgpd local_asn is eBGP-only and its inbound loop check also rejects paths containing the global AS, while GoBGP checks only local-as",
            ),
            "vrf" => skip_key(
                model,
                source,
                "vrf",
                &format!("{label}: config.vrf"),
                "GoBGP VRF neighbor: rustbgpd has no VRF neighbors; run a separate daemon or global instance and configure [[vrfs]] by hand where applicable",
            ),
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

fn neighbor(model: &mut Model, source: &str, idx: usize, value: &toml::Value) {
    let address_label = value
        .get("config")
        .and_then(|c| c.get("neighbor-address"))
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let label = format!("neighbors[{idx}] ({address_label})");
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
        local_asn: None,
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
        bfd: None,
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
        local_asn: None,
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
