//! `GoBGP` TOML configuration structural frontend.
//!
//! Walks the parsed TOML value against an explicit whitelist of
//! consumed keys; everything else is reported. Line numbers are
//! recovered by scanning the source text for the first occurrence of
//! the offending key/table header (`GoBGP` configs use explicit table
//! headers, so this is reliable in practice; a miss reports without a
//! line rather than guessing).

use super::{
    FamilyLimit, GENERIC_GUIDANCE, Group, ImportError, MaxPrefixAction, Model, Neighbor,
    RPOL_GUIDANCE, Skip,
};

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
                    warn_wrong_container(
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
                    warn_wrong_container(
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
                "kernel/FIB export: configure rustbgpd [[fib_tables]] by hand",
            ),
            "policy-definitions" | "defined-sets" => {
                skip_key(&mut model, input, key, key, RPOL_GUIDANCE);
            }
            "dynamic-neighbors" => skip_key(
                &mut model,
                input,
                key,
                key,
                "declare via rustbgpd [[dynamic_neighbors]] by hand",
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

/// Report a container with the wrong TOML type without printing its contents
/// (a mis-bracketed `[neighbors.config]` table or `config = [...]` array can
/// contain `auth-password`).
fn warn_wrong_container(
    model: &mut Model,
    field: &str,
    value: &toml::Value,
    expected: &str,
    tail: &str,
) {
    model.warnings.push(format!(
        "{field} is {}, expected {expected}; {tail}",
        type_with_article(value),
    ));
}

/// `as_str` with the drop made visible: a non-string value on a string
/// field becomes a report warning (exit 2) instead of vanishing.
fn string_field(model: &mut Model, field: &str, value: &toml::Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        Some(s.to_owned())
    } else {
        if value.is_table() || value.is_array() {
            warn_wrong_container(
                model,
                field,
                value,
                "a string",
                "dropped — carry it over by hand if needed",
            );
        } else {
            model.warnings.push(format!(
                "{field} = {value} is not a string; dropped — carry it over by hand if needed"
            ));
        }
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
        if value.is_table() || value.is_array() {
            warn_wrong_container(
                model,
                field,
                value,
                "a u32 (0..=4294967295)",
                "dropped — carry it over by hand if needed",
            );
        } else {
            model.warnings.push(format!(
                "{field} = {value} is not a valid u32 (0..=4294967295); dropped — carry it \
                 over by hand if needed"
            ));
        }
    }
    parsed
}

/// As `u32_field`, for fields rustbgpd bounds to u16 (`hold_time`).
fn u16_field(model: &mut Model, field: &str, value: &toml::Value) -> Option<u16> {
    let parsed = as_u32(value).and_then(|v| u16::try_from(v).ok());
    if parsed.is_none() {
        if value.is_table() || value.is_array() {
            warn_wrong_container(
                model,
                field,
                value,
                "a u16 (0..=65535)",
                "dropped — the rustbgpd default applies",
            );
        } else {
            model.warnings.push(format!(
                "{field} = {value} is not a valid u16 (0..=65535); dropped — the rustbgpd \
                 default applies"
            ));
        }
    }
    parsed
}

/// First 1-based source line containing `needle`.
fn line_of(source: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    source
        .lines()
        .position(|l| l.contains(needle))
        .map(|i| i + 1)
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
        warn_wrong_container(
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
                    warn_wrong_container(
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
    group_name: Option<String>,
    remote_asn: Option<u32>,
    description: Option<String>,
    peer_group: Option<String>,
    hold_time: Option<u16>,
    families: Vec<String>,
    max_prefixes_ipv4_unicast: Option<u32>,
    max_prefixes_ipv6_unicast: Option<u32>,
    auth_present: bool,
    admin_down: Option<bool>,
}

fn session(
    model: &mut Model,
    source: &str,
    header: &str,
    label: &str,
    value: &toml::Value,
) -> Session {
    let mut s = Session::default();
    let Some(table) = value.as_table() else {
        warn_wrong_container(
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
            "config" => session_config(model, source, label, val, &mut s),
            "timers" => timers(model, source, label, val, &mut s),
            "afi-safis" => {
                if let Some(items) = val.as_array() {
                    for afi in items {
                        afi_safi(model, source, header, label, afi, &mut s);
                    }
                } else {
                    warn_wrong_container(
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

fn session_config(
    model: &mut Model,
    source: &str,
    label: &str,
    val: &toml::Value,
    s: &mut Session,
) {
    let Some(config) = val.as_table() else {
        warn_wrong_container(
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
            "neighbor-address" => {
                s.address = string_field(model, &format!("{label}: config.neighbor-address"), cval);
            }
            "peer-group-name" => {
                s.group_name =
                    string_field(model, &format!("{label}: config.peer-group-name"), cval);
            }
            "peer-as" => {
                s.remote_asn = u32_field(model, &format!("{label}: config.peer-as"), cval);
            }
            "description" => {
                s.description = string_field(model, &format!("{label}: config.description"), cval);
            }
            "peer-group" => {
                s.peer_group = string_field(model, &format!("{label}: config.peer-group"), cval);
            }
            "auth-password" => match cval.as_str() {
                Some(p) => s.auth_present = !p.is_empty(),
                None => model.warnings.push(format!(
                    "{label}: config.auth-password is not a string; ignored — set \
                     md5_password manually if TCP MD5/auth is required"
                )),
            },
            "admin-down" => match cval.as_bool() {
                Some(admin_down) => s.admin_down = Some(admin_down),
                None if cval.is_table() || cval.is_array() => warn_wrong_container(
                    model,
                    &format!("{label}: config.admin-down"),
                    cval,
                    "a boolean",
                    "dropped — set admin_down by hand if the session must stay down",
                ),
                None => model.warnings.push(format!(
                    "{label}: config.admin-down = {cval} is not a boolean; \
                     dropped — set admin_down by hand if the session must stay down"
                )),
            },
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

fn timers(model: &mut Model, source: &str, label: &str, value: &toml::Value, s: &mut Session) {
    let Some(table) = value.as_table() else {
        warn_wrong_container(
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
            warn_wrong_container(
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
                }
                "keepalive-interval" => {}
                other => skip_key(
                    model,
                    source,
                    other,
                    &format!("{label}: timers.config.{other}"),
                    GENERIC_GUIDANCE,
                ),
            }
        }
        if let (Some(keepalive), Some(hold)) = (keepalive, s.hold_time)
            && keepalive * 3 != u32::from(hold)
        {
            model.warnings.push(format!(
                "{label}: keepalive {keepalive}s is not hold/3 ({hold}/3); rustbgpd \
                 always derives keepalive as hold_time/3"
            ));
        }
    }
}

fn afi_safi(
    model: &mut Model,
    source: &str,
    header: &str,
    label: &str,
    value: &toml::Value,
    s: &mut Session,
) {
    let Some(table) = value.as_table() else {
        warn_wrong_container(
            model,
            &format!("{label}: afi-safis entry"),
            value,
            "a table",
            "skipped",
        );
        return;
    };
    let Some(config_val) = table.get("config") else {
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
        warn_wrong_container(
            model,
            &format!("{label}: afi-safi.config"),
            config_val,
            "a table",
            "skipped",
        );
        return;
    };
    let Some(name_val) = config.get("afi-safi-name") else {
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
        if name_val.is_table() || name_val.is_array() {
            warn_wrong_container(
                model,
                &format!("{label}: afi-safi.config.afi-safi-name"),
                name_val,
                "a string",
                "skipped",
            );
        } else {
            model.warnings.push(format!(
                "{label}: afi-safi.config.afi-safi-name = {name_val} is not a string; skipped"
            ));
        }
        return;
    };
    let (family, ipv6) = match name {
        "ipv4-unicast" => ("ipv4_unicast", false),
        "ipv6-unicast" => ("ipv6_unicast", true),
        other => {
            skip_key(
                model,
                source,
                other,
                &format!("{label}: afi-safi {other}"),
                "address family outside the structural subset (ipv4/ipv6 unicast only)",
            );
            return;
        }
    };
    s.families.push(family.to_owned());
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
                None if cval.is_table() || cval.is_array() => warn_wrong_container(
                    model,
                    &format!("{label}: afi-safi {name}: config.enabled"),
                    cval,
                    "a boolean",
                    "ignored — review `families` by hand",
                ),
                None => model.warnings.push(format!(
                    "{label}: afi-safi {name}: config.enabled = {cval} is not a boolean; \
                     ignored — review `families` by hand"
                )),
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
        warn_wrong_container(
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
            warn_wrong_container(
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
                            // GoBGP treats 0 as "no limit"; dropping it is a translation, not a loss.
                            .filter(|limit| *limit > 0)
                    {
                        if ipv6 {
                            s.max_prefixes_ipv6_unicast = Some(limit);
                        } else {
                            s.max_prefixes_ipv4_unicast = Some(limit);
                        }
                    }
                }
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

fn neighbor(model: &mut Model, source: &str, idx: usize, value: &toml::Value) {
    let address_label = value
        .get("config")
        .and_then(|c| c.get("neighbor-address"))
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let label = format!("neighbors[{idx}] ({address_label})");
    let s = session(model, source, "neighbors", &label, value);
    let Some(address) = s.address else {
        model.skips.push(Skip {
            line: None,
            stanza: label,
            guidance: "entry has no neighbor-address; not translated".to_owned(),
        });
        return;
    };
    model.neighbors.push(Neighbor {
        source_line: line_of(source, &address).unwrap_or(0),
        address,
        remote_asn: s.remote_asn,
        description: s.description,
        peer_group: s.peer_group,
        hold_time: s.hold_time,
        keepalive: None,
        families: s.families,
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

fn peer_group(model: &mut Model, source: &str, value: &toml::Value) {
    let name_label = value
        .get("config")
        .and_then(|c| c.get("peer-group-name"))
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let label = format!("peer-groups ({name_label})");
    let s = session(model, source, "peer-groups", &label, value);
    let Some(name) = s.group_name else {
        model.skips.push(Skip {
            line: None,
            stanza: label,
            guidance: "entry has no peer-group-name; not translated".to_owned(),
        });
        return;
    };
    model.groups.push(Group {
        name,
        parent_group: None,
        remote_asn: s.remote_asn,
        hold_time: s.hold_time,
        keepalive: None,
        families: s.families,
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
