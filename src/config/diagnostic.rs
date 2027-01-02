use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::ops::Range;

use toml_edit::{Document, Item, TableLike, Value};

use super::ConfigError;

/// Render a `ConfigError` with source-level context (rustc-style diagnostics).
///
/// For TOML parse errors, uses the span from `toml::de::Error`.
/// For semantic validation errors, uses `toml_edit` to locate the offending
/// key/value in the source document.
///
/// Returns `None` if no source span can be determined.
pub fn render_diagnostic(source: &str, path: &str, error: &ConfigError) -> Option<String> {
    let (span, label) = error_span_and_label(source, error)?;
    // For parse errors, use a short heading instead of the full Display
    // (which already contains its own mini-snippet).
    let heading = match error {
        ConfigError::Parse(_) => "failed to parse config".to_string(),
        _ => error.to_string(),
    };
    Some(render_snippet(source, path, span, &heading, &label))
}

/// The error as `path:line:column: message`, for a reader who may not see the
/// file: no source text, and no value of the file in the message. The names of
/// unknown keys stay, with the suggested key.
pub(super) fn render_location(source: &str, path: &str, error: &ConfigError) -> String {
    let spanned = error_span_and_label(source, error);
    let message = match (error, &spanned) {
        (ConfigError::Parse(_), Some((_, label))) => hide_quoted(&redact_label(label)),
        (ConfigError::Parse(error), None) => hide_quoted(&redact_label(&parse_message(error))),
        // The path is the entry in `rpol_files`; the reason names positions.
        (ConfigError::InvalidRpolFile { path, reason }, _) => {
            format!("rpol policy file {path}: {}", hide_quoted(reason))
        }
        _ => hide_quoted(&error.to_string()),
    };
    match spanned {
        Some((span, _)) => {
            let (line, column) = line_and_column(source, span.start);
            format!("{path}:{line}:{column}: {message}")
        }
        None => format!("{path}: {message}"),
    }
}

/// One-based line and byte column of a byte offset.
fn line_and_column(source: &str, offset: usize) -> (usize, usize) {
    let before = &source[..offset.min(source.len())];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (
        before.matches('\n').count() + 1,
        before.len() - line_start + 1,
    )
}

/// Replace what stands in double quotes: messages quote the values of the
/// file that way, and put the words they bring along in backticks. A quote that
/// is never closed hides the rest.
fn hide_quoted(message: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                out.push_str(if quoted { "\"..." } else { "\"" });
            }
            '\\' if quoted => {
                chars.next();
            }
            _ if quoted => {}
            _ => out.push(c),
        }
    }
    out
}

/// serde's message. An unknown key of a TCP-AO key table loses its name: a
/// misplaced secret can stand there. The expected keys identify the table.
fn parse_message(error: &toml::de::Error) -> Cow<'_, str> {
    let message = error.message();
    match message.rsplit_once("`, expected one of `key`, `send_id`") {
        Some((_, rest)) if message.starts_with("unknown field `") => {
            format!("unknown field, expected one of `key`, `send_id`{rest}").into()
        }
        _ => message.into(),
    }
}

/// Every key of the config schema.
fn known_keys() -> BTreeSet<String> {
    fn collect(schema: &serde_json::Value, keys: &mut BTreeSet<String>) {
        match schema {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::Object(properties)) = map.get("properties") {
                    keys.extend(properties.keys().cloned());
                }
                for value in map.values() {
                    collect(value, keys);
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    collect(value, keys);
                }
            }
            _ => {}
        }
    }
    let mut keys = BTreeSet::new();
    collect(schemars::schema_for!(super::Config).as_value(), &mut keys);
    keys
}

/// Whether a diagnostic may show this line of the file: one setting of the
/// schema with a plain value, where neither the key nor its table names a
/// secret. A file that is not valid TOML shows no line, because a secret can
/// be in any of them.
fn shows_no_secret(source: &str, line: Range<usize>) -> bool {
    const SECRET: [&str; 6] = ["passw", "secret", "md5", "key", "token", "tcp_ao"];
    let names_secret = |name: &str| SECRET.iter().any(|marker| name.contains(marker));
    let text = source[line.clone()].trim_end();
    // A line inside a string or an array leaves the text before it open.
    if text.contains('#') || parse_im(source).is_none() || parse_im(&source[..line.start]).is_none()
    {
        return false;
    }
    let Some(setting) = parse_im(text) else {
        return false;
    };
    let plain = |value: &toml_edit::Value| !value.is_inline_table() && !value.is_array();
    setting.iter().next().is_some_and(|(key, item)| {
        let one_value = match item.as_array() {
            Some(values) => values.iter().all(plain),
            None => item.as_value().is_some_and(plain),
        };
        one_value
            && !names_secret(key)
            && !enclosing_header(source, line.start).is_some_and(names_secret)
            && known_keys().contains(key)
    })
}

/// Map a `ConfigError` to (byte span, underline label) using the TOML source.
#[expect(
    clippy::too_many_lines,
    reason = "one exhaustive match keeps span arms and the file-only allowlist checked against ConfigError"
)]
fn error_span_and_label(source: &str, error: &ConfigError) -> Option<(Range<usize>, String)> {
    match error {
        ConfigError::Parse(e) => {
            let span = e.span()?;
            let message = parse_message(e);
            let label = unknown_field_label(source, span.start, &message)
                .or_else(|| empty_list_label(source, span.clone(), &message))
                .or_else(|| missing_field_label(source, span.clone(), &message))
                .or_else(|| duplicate_key_label(source, span.clone(), &message))
                .unwrap_or_else(|| with_table_context(source, span.start, &message));
            Some((span, label))
        }
        ConfigError::InvalidLocalAsn { .. } => {
            lookup_value_span(source, &["global", "asn"], "AS 0 is reserved")
        }
        ConfigError::InvalidRouterId { reason, .. } => {
            lookup_value_span(source, &["global", "router_id"], reason)
        }
        ConfigError::InvalidListenAddresses { reason } => {
            lookup_value_span(source, &["global", "listen_addresses"], reason)
        }
        ConfigError::InvalidNeighborAddress { value, reason } => {
            find_neighbor_field_span(source, value, "address", reason)
        }
        ConfigError::InvalidNeighborConfig {
            address,
            field,
            reason,
        } => {
            if matches!(field.as_str(), "families" | "required_families") {
                find_family_field_span(source, address, field, reason)
            } else {
                find_neighbor_field_span(source, address, field, reason)
            }
        }
        ConfigError::InvalidPrometheusAddr { reason, .. } => {
            lookup_value_span(source, &["global", "telemetry", "prometheus_addr"], reason)
        }
        ConfigError::InvalidHoldTime { value } => {
            find_value_anywhere(source, "hold_time", &value.to_string(), "must be 0 or >= 3")
        }
        ConfigError::InvalidMinHoldTime { value } => find_value_anywhere(
            source,
            "min_hold_time",
            &value.to_string(),
            "must be between 3 and 65535",
        ),
        ConfigError::InvalidMinHoldTimeForHoldTime { minimum, hold_time } => find_value_anywhere(
            source,
            "min_hold_time",
            &minimum.to_string(),
            &format!("effective hold_time {hold_time} must be non-zero and at least min_hold_time"),
        ),
        ConfigError::InvalidSendHoldTime { value, hold_time } => find_value_anywhere(
            source,
            "send_hold_time",
            &value.to_string(),
            &format!("must be 0 (disabled) or greater than hold_time {hold_time} (RFC 9687)"),
        ),
        ConfigError::InvalidLocalAddress { value, reason } => {
            find_value_anywhere(source, "local_address", value, reason)
        }
        ConfigError::InvalidLocalIpv6Nexthop { value, .. } => find_value_anywhere(
            source,
            "local_ipv6_nexthop",
            value,
            "not a valid IPv6 address",
        ),
        ConfigError::InvalidRuntimeStateDir { reason, .. } => {
            lookup_value_span(source, &["global", "runtime_state_dir"], reason)
        }
        ConfigError::InvalidGrpcConfig { reason } => grpc_error_span_and_label(source, reason),
        ConfigError::UndefinedPeerGroup { name, .. } => find_value_anywhere(
            source,
            "peer_group",
            name,
            &format!("peer group {name:?} is not defined"),
        ),
        ConfigError::UndefinedPolicy { name, .. } => {
            find_string_in_source(source, name, &format!("policy {name:?} is not defined"))
        }
        ConfigError::InvalidGrConfig { reason } => try_gr_field_span(source, reason),
        ConfigError::InvalidRrConfig { reason } => {
            if reason.contains("cluster_id") {
                lookup_value_span(source, &["global", "cluster_id"], reason)
            } else if reason.contains("orr_vantage") {
                // Checked before route_reflector_client: the
                // "orr_vantage requires route_reflector_client" reason
                // mentions both, and the rr-client key may be absent
                // (that IS the error) while the vantage is present.
                find_value_anywhere(source, "orr_vantage", "", reason)
            } else if reason.contains("route_reflector_client") {
                find_value_anywhere(source, "route_reflector_client", "true", reason)
            } else {
                None
            }
        }
        ConfigError::InvalidRemovePrivateAs { reason } => {
            find_value_anywhere(source, "remove_private_as", "", reason)
        }
        ConfigError::InvalidLogLevel { value } => find_value_anywhere(
            source,
            "log_level",
            value,
            "expected error, warn, info, debug, or trace",
        ),
        ConfigError::InvalidSlowPeerThreshold { value } => find_value_anywhere(
            source,
            "slow_peer_threshold_pct",
            &value.to_string(),
            "must be between 1 and 100 (percent of the outbound writer buffer)",
        ),
        ConfigError::InvalidRouteServerConfig { reason } => {
            let (field, value) = [
                ("discard_path_attributes", ""),
                ("per_client_best", "true"),
                ("next_hop_ownership", ""),
                ("route_server_client", "true"),
            ]
            .into_iter()
            .find(|(field, _)| reason.contains(field))?;
            find_value_anywhere(source, field, value, reason)
        }
        ConfigError::InvalidMrtConfig { reason } => {
            let field = reason
                .strip_prefix("mrt.")?
                .split(|c: char| c.is_whitespace() || c == ':')
                .next()?;
            lookup_value_span(source, &["mrt", field], reason)
        }
        ConfigError::InvalidInboundAdmissionConfig { reason } => {
            let field = reason
                .strip_prefix("inbound_admission.")?
                .split(|c: char| c.is_whitespace() || c == ':')
                .next()?;
            lookup_value_span(source, &["inbound_admission", field], reason)
        }
        ConfigError::InvalidBlackholeDiscardLimits { reason } => {
            let field = [
                "blackhole_discard_max_active",
                "blackhole_discard_install_rate_per_minute",
                "blackhole_discard_install_burst",
            ]
            .into_iter()
            .find(|field| reason.contains(field))?;
            lookup_value_span(source, &["global", field], reason)
        }
        // Explicit allowlist: a new variant must choose a span or a file-only
        // diagnostic here. InvalidRpolFile already carries its own source.
        ConfigError::Io(_)
        | ConfigError::InvalidUnnumbered { .. }
        | ConfigError::InvalidNextHopTracking { .. }
        | ConfigError::InvalidPolicyEntry { .. }
        | ConfigError::PolicyChainTooLarge { .. }
        | ConfigError::InvalidRpkiConfig { .. }
        | ConfigError::UndefinedNeighborSet { .. }
        | ConfigError::InvalidNeighborSet { .. }
        | ConfigError::InvalidBmpCollector { .. }
        | ConfigError::InvalidGnmiDialout { .. }
        | ConfigError::InvalidOrrVantage { .. }
        | ConfigError::InvalidDynamicNeighbor { .. }
        | ConfigError::InvalidEvpnInstance { .. }
        | ConfigError::InvalidEthernetSegment { .. }
        | ConfigError::InvalidEvpnCoreIsolation { .. }
        | ConfigError::InvalidEvpnIpVrf { .. }
        | ConfigError::InvalidManagedNetdev { .. }
        | ConfigError::InvalidFibTable { .. }
        | ConfigError::InvalidVrf { .. }
        | ConfigError::InvalidSrv6 { .. }
        | ConfigError::InvalidNetworks { .. }
        | ConfigError::InvalidBfd { .. }
        | ConfigError::InvalidRpolFile { .. } => None,
    }
}

fn grpc_error_span_and_label(source: &str, reason: &str) -> Option<(Range<usize>, String)> {
    if reason.contains("grpc_tcp.address") {
        lookup_key_span(source, &["global", "telemetry", "grpc_tcp"], reason)
    } else if reason.contains("grpc_uds.path") {
        lookup_value_span(source, &["global", "telemetry", "grpc_uds", "path"], reason)
    } else if reason.contains("grpc_uds.mode") {
        lookup_value_span(source, &["global", "telemetry", "grpc_uds", "mode"], reason)
    } else {
        None
    }
}

/// The most expected keys that an unknown key without a suggestion lists.
const MAX_LISTED_FIELDS: usize = 12;

/// Whether two keys have a word of at least four letters in common, such as
/// `prefix_limit` and `max_prefixes`.
fn shares_a_word(name: &str, candidate: &str) -> bool {
    name.split(['_', '-']).filter(|a| a.len() >= 4).any(|a| {
        candidate
            .split('_')
            .any(|b| b.len() >= 4 && (a.starts_with(b) || b.starts_with(a)))
    })
}

/// For serde `deny_unknown_fields` messages ("unknown field `x`, expected
/// one of `a`, `b`, ..."), rewrite the label as a did-you-mean suggestion.
/// The candidate set is parsed out of serde's own expected-field list, which
/// is generated from the schema structs — so it can never drift from the
/// actual fields. Policy statement errors also point at the richer `.rpol`
/// frontend. With no suggestion, a short list stays: `None` keeps the original
/// message. A neighbor has more than a hundred settings, which nobody reads.
fn unknown_field_label(source: &str, offset: usize, message: &str) -> Option<String> {
    let rest = message.strip_prefix("unknown field `")?;
    let (name, rest) = rest.split_once('`')?;
    // Every backtick-quoted token after the field name is a valid key.
    // "there are no fields" carries none and falls through to None.
    let candidates = rest.split('`').skip(1).step_by(2).filter(|c| !c.is_empty());
    // This field belongs to PolicyStatementConfig. Use serde's vocabulary
    // rather than a table-name heuristic: statements also occur in inline
    // arrays and quoted or dotted TOML tables.
    let policy_statement = candidates.clone().any(|key| key == "match_as_path");
    let mut suggestions = rustbgpd_policy::rpol::closest_matches(name, candidates.clone(), 3);
    if suggestions.is_empty() {
        suggestions = candidates
            .clone()
            .filter(|candidate| {
                candidate
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with('_'))
            })
            .take(3)
            .collect();
    }
    if suggestions.is_empty() {
        suggestions = candidates
            .clone()
            .filter(|candidate| shares_a_word(name, candidate))
            .take(5)
            .collect();
    }
    let table = || {
        unknown_field_owner(source, offset)
            .map(|t| format!(" in {t}"))
            .unwrap_or_default()
    };
    let mut label = if let Some((last, head)) = suggestions.split_last() {
        let alternatives = if head.is_empty() {
            format!("`{last}`")
        } else {
            let head = head
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{head} or `{last}`")
        };
        format!(
            "unknown field `{name}`{}; did you mean {alternatives}?",
            table()
        )
    } else if candidates.count() > MAX_LISTED_FIELDS {
        format!(
            "unknown field `{name}`{}, and no setting there has a similar name; \
             see docs/reference/configuration.md",
            table()
        )
    } else {
        return None;
    };
    if policy_statement {
        label.push_str(
            "\nhelp: TOML policy statements support literal matches and actions; \
             for richer expressions use .rpol; see docs/reference/rpol-language.md",
        );
    }
    Some(label)
}

/// A file that the daemon wrote holds `fib_tables = []` for an unused list, so
/// a `[[fib_tables]]` entry added to it is a duplicate key.
fn empty_list_label(source: &str, span: Range<usize>, message: &str) -> Option<String> {
    if !message.starts_with("duplicate key") {
        return None;
    }
    let key = source.get(span)?.trim();
    let empty = source.lines().any(|line| {
        line.split_once('=')
            .is_some_and(|(name, value)| name.trim() == key && value.trim() == "[]")
    });
    empty.then(|| {
        format!(
            "{message}\nhelp: the file already has the empty list `{key} = []`; \
             delete that line to add `{key}` entries"
        )
    })
}

/// Name the table that owns a missing required field.
fn missing_field_label(source: &str, span: Range<usize>, message: &str) -> Option<String> {
    let rest = message.strip_prefix("missing field `")?;
    let (field, _) = rest.split_once('`')?;
    // A field missing at the root, or in a table that only the header of a
    // subtable opens, has the span of other text: no header there is its table.
    let text = source.get(span.clone())?;
    if !text.starts_with('{') && (!text.starts_with('[') || text.contains('\n')) {
        return Some(message.to_string());
    }
    let table = owner_at(source, span.start)?;
    let hint = if field == "router_id" && table == "[global]" {
        "; use a nonzero dotted quad even on an IPv6-only host"
    } else {
        ""
    };
    Some(format!("missing field `{field}` in {table}{hint}"))
}

/// Name the duplicated key or table.
fn duplicate_key_label(source: &str, span: Range<usize>, message: &str) -> Option<String> {
    if !message.starts_with("duplicate key") {
        return None;
    }
    let (line_start, line) = line_at(source, span.start);
    if let Some(header) = header_on_line(source, line_start, line) {
        return Some(format!("duplicate table {header}"));
    }
    let key = if source[line_start..span.start].contains('=') {
        source.get(span.clone()).filter(|key| is_schema_key(key))?
    } else {
        schema_key_on_line(source, line_start, line)?
    };
    Some(match owner_at(source, span.start) {
        Some(table) => format!("{message} `{key}` in {table}"),
        None => format!("{message} `{key}`"),
    })
}

/// Name the table that owns a parse error when the message does not already.
fn with_table_context(source: &str, offset: usize, message: &str) -> String {
    let table = if message.starts_with("unknown field") {
        unknown_field_owner(source, offset)
    } else {
        owner_at(source, offset)
    };
    match table {
        Some(table) => format!("{message} (in {table})"),
        None => message.to_string(),
    }
}

/// The table that owns `offset`, such as `[global]`. An offset in the value of
/// a setting adds its key: `[global].asn` or `[[neighbors]].tcp_ao`.
fn owner_at(source: &str, offset: usize) -> Option<String> {
    // The value can start on an earlier line, such as an array of tables.
    let doc = parse_im(source);
    let setting = doc
        .as_ref()
        .and_then(|doc| setting_start(doc.as_table(), offset));
    let (line_start, line) = line_at(source, setting.unwrap_or(offset));
    let Some(header) =
        header_on_line(source, line_start, line).or_else(|| enclosing_header(source, line_start))
    else {
        let key = schema_key_on_line(source, line_start, line)?;
        return inline_owner(doc.as_ref()?.get(key)?.as_value()?, key, offset);
    };
    if header.contains(['"', '\'']) {
        return None;
    }
    let in_value = source[line_start..offset.min(source.len())].contains('=');
    Some(match schema_key_on_line(source, line_start, line) {
        Some(key) if in_value => format!("{header}.{key}"),
        _ => header.to_string(),
    })
}

/// Root inline tables have no preceding header. Show the same table and
/// setting as for a header, without repeating arbitrary names or values.
fn inline_owner(value: &Value, key: &str, offset: usize) -> Option<String> {
    let (table, mut owner) = match value {
        Value::InlineTable(table) => (table, format!("[{key}]")),
        Value::Array(values) => {
            let row = values
                .iter()
                .find(|v| v.span().is_some_and(|s| s.contains(&offset)))?;
            (row.as_inline_table()?, format!("[[{key}]]"))
        }
        _ => return None,
    };
    if let Some((name, _)) = table
        .iter()
        .find(|(_, item)| item.span().is_some_and(|s| s.contains(&offset)))
        && is_schema_key(name)
    {
        owner.push('.');
        owner.push_str(name);
    }
    Some(owner)
}

/// The start of the setting whose value holds `offset`.
fn setting_start(table: &dyn TableLike, offset: usize) -> Option<usize> {
    table.iter().find_map(|(name, item)| match item {
        Item::Table(table) => setting_start(table, offset),
        Item::ArrayOfTables(tables) => tables.iter().find_map(|t| setting_start(t, offset)),
        Item::Value(value) if value.span()?.contains(&offset) => {
            Some(table.get_key_value(name)?.0.span()?.start)
        }
        _ => None,
    })
}

/// The start and the text of the line that holds `offset`.
fn line_at(source: &str, offset: usize) -> (usize, &str) {
    let offset = offset.min(source.len());
    let start = source[..offset].rfind('\n').map_or(0, |i| i + 1);
    let end = source[offset..]
        .find('\n')
        .map_or(source.len(), |i| offset + i);
    (start, &source[start..end])
}

/// The table header that this line is. Other text can start with a bracket:
/// a line of a string or an array, or a header with a pasted setting.
fn header_on_line<'a>(source: &str, line_start: usize, line: &'a str) -> Option<&'a str> {
    let text = line.split('#').next()?.trim();
    (text.starts_with('[')
        && !text.contains(['"', '\''])
        && parse_im(text).is_some()
        && parse_im(&source[..line_start]).is_some())
    .then_some(text)
}

/// The key of the setting on this line. A pasted secret can stand before a
/// `=`, so only a key of the schema that starts a setting is returned.
fn schema_key_on_line<'a>(source: &str, line_start: usize, line: &'a str) -> Option<&'a str> {
    let key = line.split_once('=')?.0.trim();
    (is_schema_key(key) && parse_im(&source[..line_start]).is_some()).then_some(key)
}

/// Whether every part of a bare or dotted key is a key of the schema.
fn is_schema_key(key: &str) -> bool {
    let known = known_keys();
    key.split('.').all(|part| known.contains(part))
}

/// The table that holds an unknown key. An unknown table name is on a header
/// line of its own, and no header there is its owner.
fn unknown_field_owner(source: &str, offset: usize) -> Option<String> {
    let (_, line) = line_at(source, offset);
    if line.trim_start().starts_with('[') {
        return None;
    }
    owner_at(source, offset)
}

/// The table header above `offset` in a file that is valid TOML.
fn enclosing_header(source: &str, offset: usize) -> Option<&str> {
    let above = &source[..offset];
    above
        .lines()
        .rev()
        .find(|line| {
            // A line inside a string or an array can look like a header, but
            // it leaves the text before it open.
            line.trim_start().starts_with('[')
                && parse_im(&above[..line.as_ptr() as usize - above.as_ptr() as usize]).is_some()
        })
        // Drop trailing comments (`[global] # core settings`); a '#' inside
        // a header would require a quoted key, which no schema key uses.
        .map(|line| line.split('#').next().unwrap_or(line).trim())
}

/// serde quotes the offending value in `invalid type`, `invalid value` and
/// `unknown variant` messages (`` invalid type: integer `12345678`, expected
/// a string ``). On a redacted line keep only the error kind and what was
/// expected; the expectation comes from the schema, never from the input.
fn redact_label(label: &str) -> String {
    for kind in ["invalid type", "invalid value", "unknown variant"] {
        if label.starts_with(kind) {
            return match label.rsplit_once(", expected ") {
                Some((_, expected)) => format!("{kind}: expected {expected}"),
                None => kind.to_string(),
            };
        }
    }
    label.to_string()
}

/// One-line summary of a TOML error for paths that parse TOML the daemon
/// produced itself: the line number and serde's message, with any quoted
/// value removed. `toml::de::Error`'s `Display` echoes the source line,
/// which may hold a secret.
pub(super) fn toml_error_summary(content: &str, error: &toml::de::Error) -> String {
    let message = redact_label(&parse_message(error));
    match error.span() {
        Some(span) => {
            let line = content[..span.start.min(content.len())]
                .matches('\n')
                .count()
                + 1;
            format!("line {line}: {message}")
        }
        None => message,
    }
}

/// The key of a setting whose value must stay hidden: a key of the schema, or
/// the unknown key that the label names anyway. Any other text before a `=` can
/// be a secret.
fn shown_key<'a>(source: &str, line_start: usize, line: &'a str, label: &str) -> Option<&'a str> {
    schema_key_on_line(source, line_start, line).or_else(|| {
        let key = line.split_once('=')?.0.trim();
        let named = label.strip_prefix("unknown field `")?.split('`').next()?;
        (key == named && parse_im(&source[..line_start]).is_some()).then_some(key)
    })
}

/// Render a source snippet with an underlined span, rustc-style.
fn render_snippet(
    source: &str,
    path: &str,
    span: Range<usize>,
    heading: &str,
    label: &str,
) -> String {
    let start = span.start.min(source.len());

    let (line_num, col) = line_and_column(source, start);
    let line_start = start + 1 - col;

    let line_end = source[start..]
        .find('\n')
        .map_or(source.len(), |i| start + i);
    let line_text = &source[line_start..line_end];

    let span_len = (span.end - span.start).max(1);
    let underline_len = span_len.min(line_end - start).max(1);

    let line_num_width = line_num.to_string().len();
    let pad = " ".repeat(line_num_width);

    let mut out = String::new();
    let _ = writeln!(out, "error: {heading}");
    let _ = writeln!(out, "{pad} --> {path}:{line_num}:{col}");
    let _ = writeln!(out, "{pad} |");
    if shows_no_secret(source, line_start..line_end) {
        let _ = writeln!(out, "{line_num} | {line_text}");
        let _ = write!(
            out,
            "{pad} | {}{} {label}",
            " ".repeat(col - 1),
            "^".repeat(underline_len),
        );
    } else if let Some(key) = shown_key(source, line_start, line_text, label) {
        // The value stays hidden whatever the key is: `md5_pasword` holds a
        // password, and a comment behind a value can too.
        let indent = line_text.len() - line_text.trim_start().len();
        let (at, carets) = if start < line_start + indent + key.len() {
            (col - 1, underline_len.min(indent + key.len() + 1 - col))
        } else {
            (indent + key.len() + " = ".len(), 1)
        };
        let _ = writeln!(
            out,
            "{line_num} | {}{key} = <redacted>",
            &line_text[..indent]
        );
        let _ = write!(
            out,
            "{pad} | {}{} {}",
            " ".repeat(at),
            "^".repeat(carets),
            hide_quoted(&redact_label(label))
        );
    } else {
        // One caret: an underline would show the length of a value.
        let _ = writeln!(out, "{line_num} | <line redacted, possibly sensitive>");
        let _ = write!(out, "{pad} | ^ {}", hide_quoted(&redact_label(label)));
    }
    out
}

/// Parse source into a `Document` (preserves spans, unlike `DocumentMut`).
fn parse_im(source: &str) -> Option<Document<String>> {
    Document::parse(source.to_owned()).ok()
}

/// Look up a value span via a dotted key path.
fn lookup_value_span(source: &str, keys: &[&str], label: &str) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    let mut item = doc.as_item();
    for key in keys {
        item = item.as_table()?.get(key)?;
    }
    let span = item.span()?;
    Some((span, label.to_string()))
}

/// Look up a key span (the key itself, not the value).
fn lookup_key_span(source: &str, keys: &[&str], label: &str) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    let mut table = doc.as_table();
    for (i, key) in keys.iter().enumerate() {
        if i == keys.len() - 1 {
            let (k, _) = table.get_key_value(key)?;
            let span = k.span()?;
            return Some((span, label.to_string()));
        }
        table = table.get(key)?.as_table()?;
    }
    None
}

/// Every neighbor and peer group of the file, with its name for a message.
fn neighbor_and_group_records(doc: &Document<String>) -> Vec<(String, &dyn TableLike)> {
    let neighbors = doc.get("neighbors");
    let tables = neighbors
        .and_then(Item::as_array_of_tables)
        .into_iter()
        .flatten()
        .map(|table| table as &dyn TableLike);
    let inline = neighbors
        .and_then(Item::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| Some(value.as_inline_table()? as &dyn TableLike));
    let named = |neighbor: &'_ dyn TableLike| {
        let text = |key| neighbor.get(key).and_then(Item::as_str);
        let vrf = text("vrf");
        match (text("address").unwrap_or_default(), text("interface")) {
            ("", Some(interface)) => format!("neighbor interface {interface}"),
            (address, interface) => format!(
                "neighbor {}",
                super::scoped_neighbor_label((address, interface, vrf))
            ),
        }
    };
    let groups = doc
        .get("peer_groups")
        .and_then(Item::as_table_like)
        .into_iter()
        .flat_map(TableLike::iter)
        .filter_map(|(name, group)| Some((format!("peer_group {name:?}"), group.as_table_like()?)));
    tables
        .chain(inline)
        .map(|neighbor| (named(neighbor), neighbor))
        .chain(groups)
        .collect()
}

/// Find `field_name` with the value `value_hint` (any value if empty) in the
/// neighbors and peer groups. Without an owner, a repeated value cannot
/// identify which record to underline.
fn find_value_anywhere(
    source: &str,
    field_name: &str,
    value_hint: &str,
    label: &str,
) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    // A group validation error names its owner even if a member overrides
    // the field. Compare the rendered name, including any escaped quotes.
    let group = label.starts_with("peer_group ");
    let mut found = neighbor_and_group_records(&doc)
        .into_iter()
        .filter(|(owner, _)| {
            !group
                || label
                    .strip_prefix(owner)
                    .is_some_and(|s| s.starts_with(": "))
        })
        .filter_map(|(owner, record)| {
            Some((owner, match_field_value(record, field_name, value_hint)?))
        });
    let (owner, span) = found.next()?;
    if !group && found.next().is_some() {
        return None;
    }
    let label = if group {
        label.to_string()
    } else {
        format!("{label} (set in {owner})")
    };
    Some((span, label))
}

/// The span of a field whose value is `value_hint`, or any value if empty.
fn match_field_value(
    record: &dyn TableLike,
    field_name: &str,
    value_hint: &str,
) -> Option<Range<usize>> {
    let item = record.get(field_name)?;
    let same = match item.as_value() {
        _ if value_hint.is_empty() => true,
        Some(Value::String(value)) => value.value() == value_hint,
        Some(Value::Integer(value)) => value.value().to_string() == value_hint,
        Some(Value::Boolean(value)) => value.value().to_string() == value_hint,
        _ => false,
    };
    same.then(|| item.span())?
}

/// Whether a TOML neighbor table is the record `label` names: an addressed
/// neighbor, its interface-scoped form (`addr%iface`), or an interface-only
/// entry (`interface <name>`).
fn neighbor_record_matches(neighbor: &toml_edit::Table, label: &str) -> bool {
    let address = neighbor
        .get("address")
        .and_then(toml_edit::Item::as_str)
        .unwrap_or_default();
    let interface = neighbor.get("interface").and_then(toml_edit::Item::as_str);
    let vrf = neighbor.get("vrf").and_then(toml_edit::Item::as_str);
    if address.is_empty()
        && let Some(interface) = interface
    {
        label.strip_prefix("interface ") == Some(interface)
    } else {
        super::scoped_neighbor_label((address, interface, vrf)) == label
    }
}

/// Look up a neighbor field, following dotted keys for nested tables.
fn neighbor_field_item<'a>(
    neighbor: &'a toml_edit::Table,
    field_name: &str,
) -> Option<&'a toml_edit::Item> {
    let mut keys = field_name.split('.');
    keys.next()
        .and_then(|first| neighbor.get(first))
        .and_then(|item| keys.try_fold(item, |item, key| item.as_table_like()?.get(key)))
}

/// Find a neighbor's field by the record label the error names.
fn find_neighbor_field_span(
    source: &str,
    address: &str,
    field_name: &str,
    label: &str,
) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    let neighbors = doc.get("neighbors")?.as_array_of_tables()?;
    neighbors
        .iter()
        .find(|neighbor| neighbor_record_matches(neighbor, address))
        .and_then(|neighbor| neighbor_field_item(neighbor, field_name))
        .and_then(toml_edit::Item::span)
        .map(|span| (span, label.to_string()))
}

/// Find a `families` / `required_families` list on the neighbor or peer group
/// the error names, preferring the first entry that is not a configured
/// family so a typo inside a multi-line list points at the bad entry.
fn find_family_field_span(
    source: &str,
    address: &str,
    field_name: &str,
    label: &str,
) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    let item = if let Some(name) = address.strip_prefix("peer_group.") {
        doc.get("peer_groups")?
            .as_table_like()?
            .get(name)?
            .as_table_like()?
            .get(field_name)?
    } else {
        let neighbor = doc
            .get("neighbors")?
            .as_array_of_tables()?
            .iter()
            .find(|neighbor| neighbor_record_matches(neighbor, address))?;
        neighbor_field_item(neighbor, field_name)?
    };
    let span = item
        .as_array()
        .and_then(|families| {
            families.iter().find_map(|family| {
                let value = family.as_str()?;
                if rustbgpd_wire::parse_family(value).is_none() {
                    family.span()
                } else {
                    None
                }
            })
        })
        .or_else(|| item.span())?;
    Some((span, label.to_string()))
}

/// Try to locate a GR-related field from the error reason text.
fn try_gr_field_span(source: &str, reason: &str) -> Option<(Range<usize>, String)> {
    // Timer errors start with the key and, for a range violation, the
    // rejected value. A group name can itself contain a timer key.
    let message = reason.rsplit_once(": ").map_or(reason, |(_, text)| text);
    let (field, detail) = message.split_once(' ')?;
    let value = if detail.starts_with("must be > 0") {
        "0"
    } else {
        detail
            .split_whitespace()
            .next()
            .filter(|word| word.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or_default()
    };
    find_value_anywhere(source, field, value, reason)
}

/// Find a quoted string in the source text (for undefined policy/chain references).
fn find_string_in_source(
    source: &str,
    needle: &str,
    label: &str,
) -> Option<(Range<usize>, String)> {
    let pattern = format!("\"{needle}\"");
    let pos = source.find(&pattern)?;
    let span = pos..pos + pattern.len();
    Some((span, label.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_parse_error() {
        let source = "[global]\nasn = \n";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err);
        assert!(rendered.is_some());
        let output = rendered.unwrap();
        assert!(output.contains("error:"));
        assert!(output.contains("-->"));
        assert!(output.contains('^'));
    }

    #[test]
    fn a_load_error_for_an_api_answer_holds_no_value() {
        let located = |body: &str| {
            let source = format!("{SECRET_TEST_HEAD}{body}");
            let error = super::super::Config::load_from_toml_source_classified(
                &source,
                "config.toml",
                None,
                None,
                super::super::DatasetBindMode::Stage,
                None,
                None,
                None,
                super::super::SourceRules::Api(None),
                super::super::ErrorText::Located,
            )
            .expect_err(body)
            .into_string();
            assert!(!error.contains("S3CR3T"), "{body}: {error}");
            error
        };
        let typo = located("hold_tme = \"S3CR3T\"\n");
        assert!(
            typo.starts_with("config.toml:12:1: unknown field `hold_tme`"),
            "{typo}"
        );
        assert!(typo.contains("did you mean `hold_time`?"), "{typo}");
        for (body, expected) in [
            ("hold_time = \"S3CR3T\"\n", "invalid type: expected u16"),
            ("peer_group = \"S3CR3T\"\n", "undefined peer_group \"...\""),
            (
                "local_ipv6_nexthop = \"S3CR3T\"\n",
                "local_ipv6_nexthop \"...\"",
            ),
            // Words that the message brings along are not values of the file.
            (
                "max_prefix_action = \"block\"\nmax_prefixes = 9\n",
                "`block` applies to the per-family bounds only",
            ),
            (
                "max_prefix_action = \"S3CR3T\"\n",
                "unknown value \"...\"; expected `shutdown`, `block`, or `warning`",
            ),
        ] {
            let error = located(body);
            assert!(error.starts_with("config.toml:12:"), "{error}");
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn hide_quoted_drops_escaped_and_open_quotes() {
        assert_eq!(hide_quoted(r#"a "b\"c" d "e"#), r#"a "..." d "..."#);
        assert_eq!(hide_quoted("no quotes"), "no quotes");
    }

    /// The log and `--check` echo a line only if it is one setting that the
    /// schema has and that names no secret. Any other line can hold one.
    #[test]
    fn only_a_plain_known_setting_is_echoed() {
        for line in [
            "token = \"S3CR3T\"",
            "psk = S3CR3T",
            "token \"S3CR3T\";",
            "\"token\" \"S3CR3T\"",
            "$token = \"S3CR3T\"",
            "- token = \"S3CR3T\"",
            "[x] token = \"S3CR3T\"",
            "[[neighbors]] token = \"S3CR3T\"",
            "hold_time = x # S3CR3T",
            "hold_time = 90 token = \"S3CR3T\"",
            "hold_time = 90 S3CR3T",
            "hold_time = \"x\" S3CR3T\"",
            "hold_time = { token = \"S3CR3T\" }",
            "hold_time = [\"x\"] token = [\"S3CR3T\"]",
            "md5_password = [\n  \"x\",\n  \"S3CR3T\"\nhold_time = 90",
            "token = [\n  \"x\",\n  \"S3CR3T=\" x\n]",
            "md5_password = \"\"\"\nhold_time = S3CR3T\\q\n\"\"\"",
            "token = \"\"\"\nx S3CR3T= \\q\n\"\"\"",
            "S3CR3T",
            "= S3CR3T",
            "hold_time = \"S3CR3T",
            "hold_time = S3CR3T",
            "families = [\"x\"] password [\"S3CR3T\"]",
            "tcp_ao = \"S3CR3T\"",
            "[neighbors.tcp_ao]\nalgorithm = \"S3CR3T\"",
            "md5_password = [\nhold_time = \"S3CR3T\"",
            "md5_password = [\nhold_time = \"S3CR3T\"\n]",
        ] {
            let rendered = render_secret_test(&format!("{line}\n"));
            assert!(!rendered.contains("S3CR3T"), "{line}: {rendered}");
        }
        let shown = |head: &str, line: &str| {
            shows_no_secret(
                &format!("{head}{line}\n"),
                head.len()..head.len() + line.len(),
            )
        };
        for line in [
            "hold_time = \"a b\"",
            "  asn = 0",
            "router_id = '1.2.3'",
            "families = [\"x\", \"y\"]",
            "families = []\r",
        ] {
            assert!(shown("", line), "{line}");
            assert!(shown("[neighbors] # x\n", line), "{line}");
            assert!(!shown("[neighbors.tcp_ao]\n", line), "{line}");
            assert!(!shown("[g.\"a\".tcp_ao]\nx = 1\n", line), "{line}");
            assert!(!shown("x = \n", line), "{line}");
        }
        for line in [
            "",
            "[global]",
            "# asn = 1",
            "token_file = \"x\"",
            "key = 1",
            "tcp_ao = \"S3CR3T\"",
            "tcp_ao.algorithm = \"S3CR3T\"",
            "asn.asn = 1",
            "asn = 1 # x",
            "families = [[\"x\"]]",
            "families = [{ asn = 1 }]",
            "unheard_of = 1",
        ] {
            assert!(!shown("", line), "{line}");
        }
        for (open, close) in [("[", "]"), ("\"\"\"", "\"\"\""), ("{", "}")] {
            let head = format!("md5_password = {open}\n");
            let source = format!("{head}hold_time = \"S3CR3T\"\n{close}\n");
            let end = head.len() + "hold_time = \"S3CR3T\"".len();
            assert!(!shows_no_secret(&source, head.len()..end), "{source}");
        }
    }

    /// Text in a string can look like a table header.
    #[test]
    fn only_a_real_header_names_the_table_of_an_unknown_key() {
        let rendered = render_secret_test("description = \"\"\"\n[S3CR3T]\n\"\"\"\nhold_tme = 1\n");
        assert!(
            rendered.contains("in [[neighbors]]; did you mean"),
            "{rendered}"
        );
        assert!(!rendered.contains("S3CR3T"), "{rendered}");
    }

    #[test]
    fn a_table_added_after_a_written_empty_list_names_the_line_to_delete() {
        for (source, key) in [
            (
                "fib_tables = []\n\n[global]\nasn = 65000\n\n[[fib_tables]]\nname = \"main\"\n",
                "fib_tables",
            ),
            (
                "[policy.definitions.edge]\nstatements = []\n\n\
                 [[policy.definitions.edge.statements]]\naction = \"permit\"\n",
                "statements",
            ),
        ] {
            let error =
                ConfigError::Parse(toml::from_str::<crate::config::Config>(source).unwrap_err());
            let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
            assert!(
                rendered.contains(&format!(
                    "duplicate key\nhelp: the file already has the empty list `{key} = []`; \
                     delete that line to add `{key}` entries"
                )),
                "{rendered}"
            );
        }
        let source = "[global]\nasn = 1\nasn = 2\n";
        let error =
            ConfigError::Parse(toml::from_str::<crate::config::Config>(source).unwrap_err());
        let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
        assert!(!rendered.contains("help:"), "{rendered}");
    }

    #[test]
    fn render_invalid_hold_time() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179
[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
hold_time = 2
";
        let error = ConfigError::InvalidHoldTime { value: 2 };
        let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
        assert!(rendered.contains("hold_time = 2"), "got: {rendered}");
        assert!(rendered.contains('^'), "got: {rendered}");
        assert!(rendered.contains("must be 0 or >= 3"), "got: {rendered}");
    }

    #[test]
    fn scoped_neighbor_error_points_at_matching_record_even_if_first_lacks_field() {
        let source = format!(
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\n\n[global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\n\
                      [[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth0\"\nremote_asn = 65001\n\n\
                      [[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth1\"\nremote_asn = 65001\nadmin_down_reason = \"{}\"\n",
            "x".repeat(129)
        );
        let validated = crate::test_support::tier_authorized_uds_test_config(&source);
        let config: super::super::Config = toml::from_str(&validated).unwrap();
        let error = config.validate().unwrap_err();
        assert!(
            matches!(&error, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "fe80::1%eth1" && field == "admin_down_reason"),
            "{error}"
        );
        let rendered = render_diagnostic(&source, "config.toml", &error).unwrap();
        assert!(rendered.contains("fe80::1%eth1"), "{rendered}");
        assert!(rendered.contains("--> config.toml:19:"), "{rendered}");
        assert!(rendered.contains("admin_down_reason ="), "{rendered}");
        assert!(rendered.contains('^'), "{rendered}");
    }

    #[test]
    fn scoped_redacted_secret_diagnostics_point_at_matching_record() {
        for (field, secret) in [
            ("md5_password", "md5_password = \"<redacted>\"\n"),
            (
                "tcp_ao.key",
                "[neighbors.tcp_ao]\nkey = \"<redacted>\"\nsend_id = 1\nrecv_id = 2\nalgorithm = \"hmac(sha256)\"\n",
            ),
        ] {
            let source = format!(
                "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n\
                 [[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth0\"\nremote_asn = 65001\n\n\
                 [[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth1\"\nremote_asn = 65001\n{secret}"
            );
            let line = source[..source.find("<redacted>").unwrap()]
                .matches('\n')
                .count()
                + 1;
            let rendered = super::super::Config::load_toml_with_diagnostics(&source, "config.toml")
                .expect_err(field);
            assert!(rendered.contains("fe80::1%eth1"), "{field}: {rendered}");
            assert!(
                rendered.contains(&format!("--> config.toml:{line}:")),
                "{field}: {rendered}"
            );
            assert!(rendered.contains(" = <redacted>\n"), "{field}: {rendered}");
            assert!(rendered.contains(" ^ "), "{field}: {rendered}");
        }
    }

    #[test]
    fn render_invalid_router_id() {
        let source = "\
[global]
asn = 65000
router_id = \"not-an-ip\"
listen_port = 179
[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"
";
        let error = ConfigError::InvalidRouterId {
            value: "not-an-ip".to_string(),
            reason: "invalid IPv4 address syntax".to_string(),
        };
        let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
        assert!(rendered.contains("not-an-ip"), "got: {rendered}");
        assert!(rendered.contains('^'), "got: {rendered}");
    }

    #[test]
    fn render_local_as_zero_points_to_global_asn() {
        // Mutation-red: removing the InvalidLocalAsn span mapping returns None.
        let source = "\
[global]
asn = 0
router_id = \"1.2.3.4\"
listen_port = 179
";
        let error = ConfigError::InvalidLocalAsn { value: 0 };
        let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
        assert!(rendered.contains("asn = 0"), "got: {rendered}");
        assert!(rendered.contains("AS 0 is reserved"), "got: {rendered}");
        assert!(rendered.contains('^'), "got: {rendered}");
    }

    #[test]
    fn render_local_router_id_zero_explains_nonzero_requirement() {
        // Mutation-red: restoring the generic IPv4 label hides the actual constraint.
        let source = "\
[global]
asn = 65000
router_id = \"0.0.0.0\"
listen_port = 179
";
        let error = ConfigError::InvalidRouterId {
            value: "0.0.0.0".to_string(),
            reason: "must be non-zero (RFC 6286 section 2.1)".to_string(),
        };
        let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
        assert!(
            rendered.contains("router_id = \"0.0.0.0\""),
            "got: {rendered}"
        );
        assert!(
            rendered
                .lines()
                .last()
                .is_some_and(|line| line.ends_with("must be non-zero (RFC 6286 section 2.1)")),
            "the source underline must carry the actual constraint: {rendered}"
        );
        assert!(rendered.contains('^'), "got: {rendered}");
    }

    #[test]
    fn render_snippet_format() {
        let source = "a = 1\nb = 1\nhold_time = 2\nc = 3\n";
        let offset = source.find("= 2").unwrap() + 2;
        let output = render_snippet(
            source,
            "test.toml",
            offset..offset + 1,
            "bad value",
            "must be >= 3",
        );
        assert!(output.contains("error: bad value"), "got: {output}");
        assert!(output.contains("--> test.toml:3:"), "got: {output}");
        assert!(output.contains("hold_time = 2"), "got: {output}");
        assert!(output.contains("^ must be >= 3"), "got: {output}");
    }

    #[test]
    fn parse_error_snippet_redacts_md5_password_line() {
        // Unterminated quote: the secret sits on the reported line or the
        // line before it; neither may be echoed.
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
md5_password = \"hunter2-secret
hold_time = 90
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(!rendered.contains("hunter2-secret"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
        assert!(
            rendered.contains("config.toml:8:") || rendered.contains("config.toml:9:"),
            "got: {rendered}"
        );
    }

    #[test]
    fn type_error_on_secret_key_keeps_value_out_of_label() {
        // Every secret below sits on (or in the table opened on) line 12.
        let neighbor = "[global]\nasn = 65000\nrouter_id = \"1.2.3.4\"\nlisten_port = 179\n\n\
                        [global.telemetry]\nlog_format = \"json\"\n\n\
                        [[neighbors]]\naddress = \"10.0.0.1\"\nremote_asn = 65001\n";
        let ao = "send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\"";
        let hex = &["0x12345678", "12345678", "305419896"][..];
        // serde quotes the value in a type error: only the error kind and
        // the expected type may stay.
        let expected = "^ invalid type: expected a string";
        for (secret, forms, label, line) in [
            (
                "md5_password = 12345678\n".to_string(),
                &["12345678"][..],
                expected,
                12,
            ),
            (
                "md5_password = 1234.5678\n".to_string(),
                &["1234.5678", "1234", "5678"][..],
                expected,
                12,
            ),
            (
                format!(
                    "[neighbors.tcp_ao]\nkey = 0x12345678\n{}\n",
                    ao.replace(", ", "\n")
                ),
                hex,
                expected,
                13,
            ),
            (
                format!("tcp_ao = {{ key = 0x12345678, {ao} }}\n"),
                hex,
                expected,
                12,
            ),
        ] {
            let source = format!("{neighbor}{secret}");
            let rendered = super::super::Config::load_toml_with_diagnostics(&source, "config.toml")
                .expect_err(&secret);
            for form in forms {
                assert!(!rendered.contains(form), "{form} leaked: {rendered}");
            }
            assert!(rendered.contains("redacted"), "got: {rendered}");
            assert!(
                rendered.contains(&format!("--> config.toml:{line}:")),
                "got: {rendered}"
            );
            assert!(rendered.contains(" ^ "), "got: {rendered}");
            assert!(rendered.contains(label), "got: {rendered}");
        }
    }

    const SECRET_TEST_HEAD: &str = "[global]\nasn = 65000\nrouter_id = \"1.2.3.4\"\n\
                                    listen_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n\
                                    [[neighbors]]\naddress = \"10.0.0.1\"\nremote_asn = 65001\n";

    fn render_secret_test(body: &str) -> String {
        super::super::Config::load_toml_with_diagnostics(
            &format!("{SECRET_TEST_HEAD}{body}"),
            "config.toml",
        )
        .expect_err(body)
    }

    #[test]
    fn later_secret_key_on_a_line_is_redacted() {
        // A missing comma in a keyring entry reports on a line whose first
        // key is `send_id`; the `key` later on the line must still redact.
        let rendered = render_secret_test(
            "tcp_ao = [\n\
             \x20 { send_id = 1, recv_id = 11, algorithm = \"hmac(sha256)\", key = \"first-secret\" },\n\
             \x20 { send_id = 2, recv_id = 12, algorithm = \"hmac(sha256)\" key = \"next-secret\" },\n\
             ]\n",
        );
        assert!(!rendered.contains("next-secret"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("--> config.toml:14:"), "got: {rendered}");
    }

    #[test]
    fn typod_and_pasted_secret_lines_are_redacted() {
        for body in [
            "md5_passwd = \"s3cr3t-typo\"\n",
            "md5_pw = \"s3cr3t-typo\"\n",
            "md5_secret = \"s3cr3t-typo\"\n",
            "md5sig = \"s3cr3t-typo\"\n",
            // Pasted from a BIRD or OpenBGPD config: no `=` on the line.
            "password \"s3cr3t-typo\";\n",
        ] {
            let rendered = render_secret_test(body);
            assert!(!rendered.contains("s3cr3t-typo"), "got: {rendered}");
            assert!(rendered.contains("redacted"), "got: {rendered}");
            assert!(rendered.contains("--> config.toml:12:"), "got: {rendered}");
        }
    }

    #[test]
    fn a_hidden_value_keeps_its_key_and_the_list_of_fields_stays_short() {
        for (body, shown) in [
            (
                "md5_pasword = \"S3CR3T\"\n",
                "12 | md5_pasword = <redacted>\n   | ^^^^^^^^^^^ unknown field `md5_pasword` \
                 in [[neighbors]]; did you mean `md5_password`?",
            ),
            (
                "  bogus_field = \"S3CR3T\" # S3CR3T\n",
                "12 |   bogus_field = <redacted>\n   |   ^^^^^^^^^^^ unknown field `bogus_field` \
                 in [[neighbors]], and no setting there has a similar name; \
                 see docs/reference/configuration.md",
            ),
            (
                "md5_password = 1234\n",
                "12 | md5_password = <redacted>\n   |                ^ invalid type: \
                 expected a string",
            ),
            (
                "hold_time = \"S3CR3T\" # S3CR3T\n",
                "12 | hold_time = <redacted>\n   |             ^ invalid type: expected u16",
            ),
            (
                "prefix_limit_v4 = \"S3CR3T\"\n",
                "`prefix_limit_v4` in [[neighbors]]; did you mean `max_prefixes`",
            ),
            // The right key in the wrong table.
            (
                "[policy]\nmd5_password = \"S3CR3T\"\n",
                "13 | md5_password = <redacted>\n   | ^^^^^^^^^^^^ unknown field `md5_password`",
            ),
        ] {
            let rendered = render_secret_test(body);
            assert!(rendered.contains(shown), "{body}: {rendered}");
            assert!(!rendered.contains("S3CR3T"), "{body}: {rendered}");
            assert!(!rendered.contains("1234"), "{body}: {rendered}");
            assert!(rendered.len() < 700, "{body}: {rendered}");
        }
    }

    #[test]
    fn multiline_secret_redaction_tracks_the_open_string() {
        // A `'''` inside an open `"""` secret does not end it: the line with
        // the bad escape is still inside the secret.
        let rendered =
            render_secret_test("md5_password = \"\"\"\nabc'''def\n\\q-secret-tail\n\"\"\"\n");
        assert!(!rendered.contains("secret-tail"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("--> config.toml:14:"), "got: {rendered}");

        // A secret closed on its own line leaves later errors echoed.
        let rendered = render_secret_test(
            "md5_password = \"\"\"closed\"\"\"\n# filler\nhold_time = \"abc\"\n",
        );
        assert!(!rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("hold_time = \"abc\""), "got: {rendered}");
    }

    #[test]
    fn a_line_in_a_string_inside_an_array_is_redacted() {
        let source = "neighbors = [{ address = \"10.0.0.1\", remote_asn = 65001, \
                      description = \"\"\"label\"\"\"\", md5_password = \"\"\"\n\
                      padding\nhunter2\\q\n\"\"\" }]\n\
                      [global]\nasn = 65000\nrouter_id = \"1.2.3.4\"\nlisten_port = 179\n\n\
                      [global.telemetry]\nlog_format = \"json\"\n";
        let rendered = super::super::Config::load_toml_with_diagnostics(source, "config.toml")
            .expect_err("bad escape");
        assert!(!rendered.contains("hunter2"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("--> config.toml:3:"), "got: {rendered}");
    }

    #[test]
    fn comment_line_does_not_mask_the_next_error() {
        let rendered = render_secret_test("# extra options\nhold_time = \"abc\"\n");
        assert!(!rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("hold_time = \"abc\""), "got: {rendered}");
        assert!(rendered.contains("string \"abc\""), "got: {rendered}");
    }

    #[test]
    fn non_secret_type_error_keeps_the_value() {
        let rendered = render_secret_test("hold_time = \"abc\"\n");
        assert!(!rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("hold_time = \"abc\""), "got: {rendered}");
        assert!(rendered.contains("string \"abc\""), "got: {rendered}");
    }

    #[test]
    fn toml_error_summary_omits_source_line_and_value() {
        let content = format!("{SECRET_TEST_HEAD}md5_password = 12345678\n");
        let error = toml::from_str::<super::super::Config>(&content).unwrap_err();
        let summary = toml_error_summary(&content, &error);
        assert_eq!(summary, "line 12: invalid type: expected a string");
    }

    #[test]
    fn redact_label_drops_quoted_values() {
        assert_eq!(
            redact_label("invalid value: string \"s3cr3t, expected x\", expected a key"),
            "invalid value: expected a key"
        );
        assert_eq!(
            redact_label("unknown variant `s3cr3t`, expected `a` or `b`"),
            "unknown variant: expected `a` or `b`"
        );
        assert_eq!(redact_label("invalid type: integer `1`"), "invalid type");
        assert_eq!(redact_label("AS 0 is reserved"), "AS 0 is reserved");
    }

    #[test]
    fn parse_error_snippet_redacts_tcp_ao_key_line() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001

[neighbors.tcp_ao]
key = \"s3cr3t-ao-key
send_id = 1
recv_id = 2
algorithm = \"hmac(sha256)\"
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(!rendered.contains("s3cr3t-ao-key"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
        assert!(
            rendered.contains("config.toml:10:") || rendered.contains("config.toml:11:"),
            "got: {rendered}"
        );
    }

    #[test]
    fn parse_error_snippet_redacts_typod_secret_key() {
        // `md5password` (no underscore) is an unknown field, not a parse
        // error at the keyword the heuristic knows — the diagnostic still
        // must not echo the secret value.
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179

[global.telemetry]
prometheus_addr = \"0.0.0.0:9179\"
log_format = \"json\"

[security.grpc]
enforcement = \"tier\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
md5password = \"hunter2-typo-secret\"
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(!rendered.contains("hunter2-typo-secret"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
    }

    #[test]
    fn parse_error_snippet_redacts_multiline_secret_value() {
        // The secret sits two lines below the `md5_password = \"\"\"` opener,
        // past the one-line lookback; the multi-line walk-back must still
        // redact it.
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
md5_password = \"\"\"
padding-line
hunter2-multiline\\qsecret
\"\"\"
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(!rendered.contains("hunter2-multiline"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
    }

    #[test]
    fn unknown_neighbor_field_full_message_golden() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179

[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
route_server_clint = true
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert_eq!(
            rendered,
            "\
error: failed to parse config
   --> config.toml:13:1
   |
13 | route_server_clint = <redacted>
   | ^^^^^^^^^^^^^^^^^^ unknown field `route_server_clint` in [[neighbors]]; \
did you mean `route_server_client`?"
        );
    }

    #[test]
    fn route_server_neighbor_key_suggests_route_server_client() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179

[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
route_server = true
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(
            rendered.contains(
                "unknown field `route_server` in [[neighbors]]; did you mean `route_server_client`?"
            ),
            "got: {rendered}"
        );
        assert!(!rendered.contains("expected one of"), "got: {rendered}");
    }

    /// Other daemons call it `network`.
    #[test]
    fn singular_network_section_suggests_networks() {
        let source = "[[network]]\nprefixes = [\"192.0.2.0/24\"]\n";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(
            rendered.contains("unknown field `network`; did you mean `networks`?"),
            "got: {rendered}"
        );
    }

    #[test]
    fn unknown_root_table_gets_suggestion_without_table_path() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179

[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbours]]
address = \"10.0.0.1\"
remote_asn = 65001
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(
            rendered.contains("did you mean `neighbors`?"),
            "got: {rendered}"
        );
        // The typo'd key IS the table header; it must not be attributed to
        // the preceding table.
        assert!(!rendered.contains("` in ["), "got: {rendered}");
    }

    #[test]
    fn unknown_nested_field_names_enclosing_table() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"

[global.telemetry]
prometheus_adr = \"0.0.0.0:9090\"
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(
            rendered.contains(
                "unknown field `prometheus_adr` in [global.telemetry]; \
did you mean `prometheus_addr`?"
            ),
            "got: {rendered}"
        );
    }

    #[test]
    fn garbage_key_gets_no_false_suggestion() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179

[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
zzzqqqxxw = 1
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(!rendered.contains("did you mean"), "got: {rendered}");
        assert!(
            rendered.contains("no setting there has a similar name"),
            "got: {rendered}"
        );
    }

    #[test]
    fn unknown_policy_statement_fields_name_the_rpol_tier() {
        for statement in [
            "[[policy.definitions.\"with.dot\".statements]]\naction = \"permit\"\nmatch_family = \"ipv6.unicast\"",
            "[[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65001\nimport_policy = [{ action = \"permit\", or = [] }]",
            "[peer_groups.customer]\nexport_policy = [{ action = \"permit\", set_local_prefx = 200 }]",
        ] {
            let base = super::super::profiles::profile_toml("lab").unwrap();
            let source = format!("{base}\n{statement}\n");
            let error: ConfigError = toml::from_str::<super::super::Config>(&source)
                .unwrap_err()
                .into();
            let rendered = render_diagnostic(&source, "config.toml", &error).unwrap();
            assert!(rendered.contains("unknown field"), "{rendered}");
            assert!(rendered.contains("TOML policy"), "{rendered}");
            assert!(rendered.contains("use .rpol"), "{rendered}");
            assert!(
                rendered.contains("docs/reference/rpol-language.md"),
                "{rendered}"
            );
            if statement.contains("set_local_prefx") {
                assert!(
                    rendered.contains("did you mean `set_local_pref`?"),
                    "{rendered}"
                );
            }
        }
    }

    #[test]
    fn rpol_tier_hint_is_scoped_to_unknown_policy_statement_fields() {
        for statement in [
            "[[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65001\nmatch_family = \"ipv6.unicast\"",
            "[policy.definitions.customer]\ndefault_acton = \"deny\"",
            "[[policy.definitions.customer.statements]]\naction = \"permit\"\nprefix = 42",
        ] {
            let base = super::super::profiles::profile_toml("lab").unwrap();
            let source = format!("{base}\n{statement}\n");
            let error: ConfigError = toml::from_str::<super::super::Config>(&source)
                .unwrap_err()
                .into();
            let rendered = render_diagnostic(&source, "config.toml", &error).unwrap();
            assert!(!rendered.contains("use .rpol"), "{rendered}");
        }
    }

    #[test]
    fn typod_secret_key_gets_suggestion_with_value_redacted() {
        let source = "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179

[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
md5password = \"hunter2-typo-secret\"
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(
            rendered.contains("did you mean `md5_password`?"),
            "got: {rendered}"
        );
        assert!(!rendered.contains("hunter2-typo-secret"), "got: {rendered}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
    }

    #[test]
    fn returns_none_for_io_error() {
        let error = ConfigError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "not found",
        ));
        assert!(render_diagnostic("", "config.toml", &error).is_none());
    }

    #[test]
    fn full_load_with_diagnostics_invalid_hold_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let source = crate::test_support::tier_authorized_uds_test_config(
            "\
[global]
asn = 65000
router_id = \"1.2.3.4\"
listen_port = 179
[global.telemetry]
prometheus_addr = \"0.0.0.0:9090\"
log_format = \"json\"

[[neighbors]]
address = \"10.0.0.1\"
remote_asn = 65001
hold_time = 2
",
        );
        std::fs::write(&path, source).unwrap();
        let err = super::super::Config::load_with_diagnostics(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("hold_time = 2"), "got: {err}");
        assert!(err.contains("must be 0 or >= 3"), "got: {err}");
        assert!(err.contains('^'), "got: {err}");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of error-text cases keeps the key-path and value contract together"
    )]
    fn error_text_names_the_key_path_and_refused_value() {
        use crate::test_support::tier_authorized_uds_test_config as authorized;

        let base = "\
[global]
asn = 65001
router_id = \"192.0.2.1\"
listen_port = 179
runtime_state_dir = \"/tmp/state\"

[global.telemetry]
log_format = \"json\"
";

        let cases: [(&str, String, &[&str]); 13] = [
            (
                "missing required field",
                "[global]\nasn = 65001\nlisten_port = 179\n".to_string(),
                &["missing field `router_id`", "[global]"],
            ),
            (
                "unbracketed IPv6 metrics address",
                authorized(&(base.to_string() + "prometheus_addr = \"::1:9179\"\n")),
                &["prometheus_addr", "127.0.0.1:9179", "[::1]:9179"],
            ),
            (
                "wrong type",
                "[global]\nasn = \"65001\"\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\n"
                    .to_string(),
                &["invalid type: string \"65001\"", "[global]"],
            ),
            (
                "duplicate key",
                "[global]\nasn = 65001\nlisten_port = 179\nlisten_port = 180\n".to_string(),
                &["duplicate key `listen_port`", "[global]"],
            ),
            (
                "relative runtime_state_dir",
                base.replace("/tmp/state", "state"),
                &["global.runtime_state_dir", "\"state\"", "must be absolute"],
            ),
            (
                "slow_peer_threshold_pct",
                authorized(
                    &(base.to_string()
                        + "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nslow_peer_threshold_pct = 0\n"),
                ),
                &["slow_peer_threshold_pct", "0", "neighbor 10.0.0.2"],
            ),
            (
                "log_level",
                authorized(
                    &(base.to_string()
                        + "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlog_level = \"verbose\"\n"),
                ),
                &["log_level", "\"verbose\"", "neighbor 10.0.0.2"],
            ),
            (
                "hold_time",
                authorized(
                    &(base.to_string()
                        + "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nhold_time = 2\n"),
                ),
                &["hold_time", "2", "neighbor 10.0.0.2"],
            ),
            (
                "gr_restart_time",
                authorized(
                    &(base.to_string()
                        + "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\ngr_restart_time = 5000\n"),
                ),
                &["gr_restart_time", "5000", "neighbor 10.0.0.2"],
            ),
            (
                "mrt.dump_interval",
                authorized(
                    &(base.to_string() + "\n[mrt]\noutput_dir = \"/tmp/mrt\"\ndump_interval = 0\n"),
                ),
                &["mrt.dump_interval", "0"],
            ),
            (
                "inbound_admission.rate_per_minute",
                authorized(
                    &(base.to_string()
                        + "\n[inbound_admission]\nenabled = true\nrate_per_minute = 0\n"),
                ),
                &["inbound_admission.rate_per_minute", "0"],
            ),
            (
                "policy statement",
                authorized(
                    &(base.to_string()
                        + "\n[policy.definitions.bad]\ndefault_action = \"permit\"\nstatements = [{ prefix = \"10.0.0.0/33\", action = \"permit\" }]\n"),
                ),
                &["policy \"bad\"", "statements[0]", "10.0.0.0/33"],
            ),
            (
                "tcp_ao missing field",
                authorized(
                    &(base.to_string()
                        + "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\ntcp_ao = { key = \"secret123\", send_id = 1, recv_id = 2 }\n"),
                ),
                &["algorithm", "tcp_ao"],
            ),
        ];

        for (label, source, expected) in cases {
            let rendered = super::super::Config::load_toml_with_diagnostics(&source, "config.toml")
                .expect_err(label);
            for needle in expected {
                assert!(
                    rendered.contains(needle),
                    "{label}: expected {needle:?} in:\n{rendered}"
                );
            }
            assert!(
                !rendered.contains("TcpAoKeyringWire"),
                "{label}: leaked an internal type name:\n{rendered}"
            );
            assert!(
                !rendered.contains("secret123"),
                "{label}: leaked a secret:\n{rendered}"
            );
        }
    }

    /// Text of the file that looks like a header or a key must not name the
    /// place of an error: a pasted secret can stand there.
    #[test]
    fn a_misplaced_secret_reaches_no_error_text() {
        use super::super::{Config, DatasetBindMode, ErrorText, SourceRules};

        let ao = "send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\"";
        let mut bodies = vec![
            "md5_password =\nS3CR3T==\n".to_string(),
            "md5_password = \"x\"\nS3CR3T==\n".to_string(),
            "md5_password = \"\"\"\nS3CR3T=\\q\n\"\"\"\n".to_string(),
            "md5_password = \"\"\"\n[S3CR3T] \\q\n\"\"\"\n".to_string(),
            "md5_password = [\n[S3CR3T]\n]\n".to_string(),
            "md5_password.S3CR3T = 1\n".to_string(),
            "[x] token = S3CR3T\n".to_string(),
            "S3CR3T = 1\nS3CR3T = 1\n".to_string(),
        ];
        for keyring in [
            "\"S3CR3T\"".to_string(),
            "[\"S3CR3T\"]".to_string(),
            "[\n[S3CR3T]\n]".to_string(),
            format!("{{ kye = \"S3CR3T\", {ao} }}"),
            format!("{{ key = \"S3CR3T\", key = \"S3CR3T\", {ao} }}"),
            format!("{{ key = {{ v = \"S3CR3T\" }}, {ao} }}"),
            "{ key = \"S3CR3T\" }".to_string(),
            format!("{{ S3CR3T = 1, {ao} }}"),
            format!("{{ \"S3CR3T\" = 1, {ao} }}"),
            format!("{{ S3CR3T.x = 1, {ao} }}"),
            format!("[{{ key = \"x\", {ao} }}, {{ S3CR3T = 1 }}]"),
            format!("[\n{{ key = \"x\", {ao} }},\n{{ S3CR3T = 1 }},\n]"),
            "{ key = \"x\", send_id = \"S3CR3T\" }".to_string(),
            format!("[{{ key = \"x\", {ao}, preferred = \"S3CR3T\" }}]"),
        ] {
            bodies.push(format!("tcp_ao = {keyring}\n"));
        }
        for header in ["[neighbors.tcp_ao]", "[[neighbors.tcp_ao]]"] {
            for line in [
                "key =\nS3CR3T==",
                "S3CR3T==",
                "send_id = \"S3CR3T\"",
                "kye = \"S3CR3T\"",
                "S3CR3T = 1",
            ] {
                bodies.push(format!("{header}\n{line}\n"));
            }
        }
        bodies.push("[neighbors.tcp_ao.S3CR3T]\nx = 1\n".to_string());
        bodies.push("tcp_ao.S3CR3T = 1\n".to_string());
        for body in bodies {
            let source = format!("{SECRET_TEST_HEAD}{body}");
            for form in [ErrorText::Source, ErrorText::Summary, ErrorText::Located] {
                let error = Config::load_from_toml_source_classified(
                    &source,
                    "config.toml",
                    None,
                    None,
                    DatasetBindMode::Stage,
                    None,
                    None,
                    None,
                    SourceRules::Api(None),
                    form,
                )
                .expect_err(&body)
                .into_string();
                assert!(!error.contains("S3CR3T"), "{body}: {error}");
            }
        }
    }

    #[test]
    fn spanless_source_parse_error_fallback_redacts_secret_values() {
        use serde::de::Error as _;
        let err =
            toml::de::Error::custom("invalid value: string \"S3CR3T-KEY\", expected a TCP-AO key");
        assert!(err.span().is_none(), "synthetic error has no span");
        let rendered = super::super::Config::format_toml_parse_error(
            "",
            "config.toml",
            err,
            crate::config::ErrorText::Source,
        );
        assert!(
            !rendered.contains("S3CR3T-KEY"),
            "spanless ErrorText::Source fallback leaked secret: {rendered}"
        );
    }

    #[test]
    fn a_parse_error_names_only_the_table_at_fault() {
        let mut wrong = Vec::new();
        let missing_router_id = "^ missing field `router_id` in [global]; \
                                 use a nonzero dotted quad even on an IPv6-only host";
        for (source, expected) in [
            (
                "[security.grpc]\nenforcement = \"tier\"\n",
                "^ missing field `global`",
            ),
            (
                "[global.telemetry]\nlog_format = \"json\"\n",
                "^ missing field `asn`",
            ),
            ("[global]\nasn = 1\n", missing_router_id),
            ("global = { asn = 1 }\n", missing_router_id),
            (
                "neighbors = [\n  { address = \"10.0.0.2\" },\n]\n",
                "^ missing field `remote_asn` in [[neighbors]]",
            ),
            (
                "global = { asn = 1, router_id = \"10.0.0.1\", listen_port = 179, telemetry = {} }\n",
                "^ missing field `log_format` in [global].telemetry",
            ),
            (
                "neighbors = [{ address = \"10.0.0.2\", remote_asn = 65001, tcp_ao = { key = \"a\", send_id = 1, recv_id = 1 } }]\n",
                "^ missing field `algorithm` in [[neighbors]].tcp_ao",
            ),
            (
                "[zzzqqq]\nx = 1\n",
                "^ unknown field `zzzqqq`, and no setting there has a similar name; \
                 see docs/reference/configuration.md",
            ),
            (
                "[[neighbors]]\ntcp_ao = { key = \"a\", key = \"b\" }\n",
                "^ duplicate key `key` in [[neighbors]].tcp_ao",
            ),
            (
                "[[neighbors]]\ntcp_ao = { kye = \"a\" }\n",
                "^ unknown field, expected one of `key`, `send_id`, `recv_id`, `algorithm`, \
                 `preferred`, `deprecated` (in [[neighbors]].tcp_ao)",
            ),
            (
                "[[neighbors]]\ntcp_ao = [\n  { key = \"a\", send_id = 1, recv_id = 1 },\n]\n",
                "^ missing field `algorithm` in [[neighbors]].tcp_ao",
            ),
            (
                "[policy.definitions.p]\nstatements = [\n  { action = \"permit\" },\n  \
                 { prefix = \"10.0.0.0/8\" },\n]\n",
                "^ missing field `action` in [policy.definitions.p].statements",
            ),
            (
                "[[neighbors]]\ntcp_ao = [1]\n",
                "^ invalid type: expected a TCP-AO key table (in [[neighbors]].tcp_ao)",
            ),
        ] {
            let error =
                ConfigError::Parse(toml::from_str::<super::super::Config>(source).unwrap_err());
            let rendered = render_diagnostic(source, "config.toml", &error).unwrap();
            if !rendered.ends_with(expected) {
                wrong.push(rendered);
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_group_error_marks_the_group_value_not_a_member_override() {
        let source = crate::test_support::tier_authorized_uds_test_config(
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [peer_groups.gr_restart_time]\ngr_eor_grace_time = 4096\n\
             [[neighbors]]\naddress = \"10.0.0.1\"\nremote_asn = 65001\n\
             peer_group = \"gr_restart_time\"\ngr_eor_grace_time = 10\n",
        );
        let error =
            super::super::Config::load_toml_with_diagnostics(&source, "config.toml").unwrap_err();
        assert!(error.contains("gr_eor_grace_time = 4096"), "{error}");
        assert!(!error.contains("gr_eor_grace_time = 10"), "{error}");
    }

    #[test]
    fn ambiguous_reflector_error_does_not_blame_the_valid_ibgp_peer() {
        let source = crate::test_support::tier_authorized_uds_test_config(
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [[neighbors]]\naddress = \"10.0.0.1\"\nremote_asn = 65000\nroute_reflector_client = true\n\
             [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nroute_reflector_client = true\n",
        );
        let error =
            super::super::Config::load_toml_with_diagnostics(&source, "config.toml").unwrap_err();
        assert!(error.contains("requires iBGP"), "{error}");
        assert!(!error.contains("route_reflector_client = true"), "{error}");
    }

    #[test]
    fn a_validation_error_names_a_record_only_if_no_other_can_be_meant() {
        let render = |neighbors: [&str; 2]| {
            let source = crate::test_support::tier_authorized_uds_test_config(&format!(
                "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\n\
                 [global.telemetry]\nlog_format = \"json\"\n\
                 [[neighbors]]\naddress = \"10.0.0.1\"\nremote_asn = 65001\n{}\n\
                 [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n{}\n\
                 [peer_groups.pg]\nmin_hold_time = 40\n",
                neighbors[0], neighbors[1]
            ));
            super::super::Config::load_toml_with_diagnostics(&source, "config.toml")
                .expect_err(neighbors[1])
        };
        // 10 and 20 hold the digits of the refused values.
        for neighbors in [
            [
                "slow_peer_threshold_pct = 10",
                "slow_peer_threshold_pct = 0",
            ],
            ["min_hold_time = 20", "min_hold_time = 2"],
            ["gr_restart_time = 100", "gr_restart_time = 5000"],
            ["gr_stale_routes_time = 100", "gr_stale_routes_time = 0"],
            ["per_client_best = false", "per_client_best = true"],
        ] {
            let error = render(neighbors);
            assert!(error.contains("(set in neighbor 10.0.0.2)"), "{error}");
        }
        for neighbors in [
            ["gr_restart_time = 5000", "gr_restart_time = 5000"],
            ["min_hold_time = 20", "min_hold_time = 20\nhold_time = 9"],
        ] {
            let error = render(neighbors);
            assert!(!error.contains("10.0.0."), "{error}");
        }
        // The group is valid; the neighbor that uses it is not.
        let error = render(["", "peer_group = \"pg\"\nhold_time = 30"]);
        assert!(
            error.ends_with("at least min_hold_time (set in peer_group \"pg\")"),
            "{error}"
        );
    }
}
