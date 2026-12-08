use std::fmt::Write as _;
use std::ops::Range;

use toml_edit::Document;

use super::ConfigError;

/// Render a `ConfigError` with source-level context (rustc-style diagnostics).
///
/// For TOML parse errors, uses the span from `toml::de::Error`.
/// For semantic validation errors, uses `toml_edit` to locate the offending
/// key/value in the source document.
///
/// Returns `None` if no source span can be determined (falls back to plain
/// `Display`).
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

/// Map a `ConfigError` to (byte span, underline label) using the TOML source.
fn error_span_and_label(source: &str, error: &ConfigError) -> Option<(Range<usize>, String)> {
    match error {
        ConfigError::Parse(e) => {
            let span = e.span()?;
            let label = unknown_field_label(source, span.start, e.message())
                .unwrap_or_else(|| e.message().to_string());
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
        } => find_neighbor_field_span(source, address, field, reason),
        ConfigError::InvalidPrometheusAddr { .. } => lookup_value_span(
            source,
            &["global", "telemetry", "prometheus_addr"],
            "not a valid socket address",
        ),
        ConfigError::InvalidHoldTime { value } => find_hold_time_span(source, *value),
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
        ConfigError::InvalidLocalIpv6Nexthop { value, .. } => find_value_anywhere(
            source,
            "local_ipv6_nexthop",
            value,
            "not a valid IPv6 address",
        ),
        ConfigError::InvalidRuntimeStateDir { .. } => lookup_value_span(
            source,
            &["global", "runtime_state_dir"],
            "must not be empty",
        ),
        ConfigError::InvalidGrpcConfig { reason } => grpc_error_span_and_label(source, reason),
        ConfigError::UndefinedPeerGroup { name } => find_value_anywhere(
            source,
            "peer_group",
            name,
            &format!("peer group {name:?} is not defined"),
        ),
        ConfigError::UndefinedPolicy { name } => {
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
        _ => None,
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

/// For serde `deny_unknown_fields` messages ("unknown field `x`, expected
/// one of `a`, `b`, ..."), rewrite the label as a did-you-mean suggestion.
/// The candidate set is parsed out of serde's own expected-field list, which
/// is generated from the schema structs — so it can never drift from the
/// actual fields. Policy statement errors also point at the richer `.rpol`
/// frontend, retaining serde's full list when no suggestion is close enough.
/// Other errors with no suggestion return `None` to keep the original message.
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
    let suggestions = rustbgpd_policy::rpol::closest_matches(name, candidates, 3);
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
        let table = enclosing_table(source, offset)
            .map(|t| format!(" in {t}"))
            .unwrap_or_default();
        format!("unknown field `{name}`{table}; did you mean {alternatives}?")
    } else if policy_statement {
        message.to_string()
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

/// The nearest TOML table header (`[global]`, `[[neighbors]]`, ...) above
/// `offset`, for naming which table an unknown key sits in. `None` for keys
/// at the document root.
fn enclosing_table(source: &str, offset: usize) -> Option<&str> {
    let upto = offset.min(source.len());
    // A typo'd table name puts the span on a header line ([[neighbours]]);
    // scanning upward from there would name the wrong (preceding) table.
    let line_start = source[..upto].rfind('\n').map_or(0, |i| i + 1);
    if source[line_start..].trim_start().starts_with('[') {
        return None;
    }
    source[..upto]
        .lines()
        .rev()
        // Drop trailing comments (`[global] # core settings`); a '#' inside
        // a header would require a quoted key, which no schema key uses.
        .map(|line| line.split('#').next().unwrap_or(line).trim())
        .find(|line| line.starts_with('[') && line.ends_with(']'))
}

/// True when a source line may carry secret material and must not be echoed
/// in a diagnostic. Keep in sync with the fields `Config::effective_redacted`
/// masks: `md5_password` and TCP-AO `key` material (which renders either on a
/// line mentioning `tcp_ao` or as a bare `key = "..."` line inside a
/// `tcp_ao` table).
fn line_mentions_secret(line: &str) -> bool {
    if line.contains("md5_password") || line.contains("tcp_ao") {
        return true;
    }
    // Typo'd or aliased secret keys (`md5password`, `Key`, `tcpao`) fail
    // deny_unknown_fields and would otherwise be echoed verbatim, secret
    // value and all. Normalize the key-ish prefix (text before `=`,
    // separator/quote characters dropped, lowercased) and redact when it
    // carries a secret marker. Only the key side is inspected, so ordinary
    // lines (`hold_time = 90`, `holdtime = 90`) keep echoing.
    let Some((key, _)) = line.split_once('=') else {
        return false;
    };
    let key: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.' | '"' | '\'' | ' ' | '\t'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    ["password", "key", "ao"]
        .iter()
        .any(|marker| key.contains(marker))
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

/// Render a source snippet with an underlined span, rustc-style.
fn render_snippet(
    source: &str,
    path: &str,
    span: Range<usize>,
    heading: &str,
    label: &str,
) -> String {
    let start = span.start.min(source.len());

    let line_num = source[..start].matches('\n').count() + 1;
    let line_start = source[..start].rfind('\n').map_or(0, |i| i + 1);
    let col = start - line_start + 1;

    let line_end = source[start..]
        .find('\n')
        .map_or(source.len(), |i| start + i);
    let line_text = &source[line_start..line_end];

    let span_len = (span.end - span.start).max(1);
    let underline_len = span_len.min(line_end - start).max(1);

    let line_num_width = line_num.to_string().len();
    let pad = " ".repeat(line_num_width);

    // A parse error's span can land on the line after the secret it belongs
    // to (an unterminated quote on `md5_password = "...` reports at the next
    // line), so check the immediately preceding line too and redact
    // conservatively.
    let prev_text = if line_start == 0 {
        ""
    } else {
        let prev_end = line_start - 1;
        let prev_start = source[..prev_end].rfind('\n').map_or(0, |i| i + 1);
        &source[prev_start..prev_end]
    };
    // A secret inside a multi-line string (`md5_password = """` with the
    // value on later lines) puts the error span two or more lines past the
    // keyword, defeating both checks above. Walk back (bounded) to the
    // nearest line above that carries a multi-line string delimiter — for an
    // error inside such a string that is its opening line — and redact when
    // that opener names a secret.
    let redact = line_mentions_secret(line_text)
        || line_mentions_secret(prev_text)
        || source[..line_start]
            .lines()
            .rev()
            .take(64)
            .find(|line| line.contains("\"\"\"") || line.contains("'''"))
            .is_some_and(line_mentions_secret);

    let mut out = String::new();
    let _ = writeln!(out, "error: {heading}");
    let _ = writeln!(out, "{pad} --> {path}:{line_num}:{col}");
    let _ = writeln!(out, "{pad} |");
    if redact {
        // Never echo the source line; a caret run sized to the span would
        // reveal the secret's length, so collapse the underline too. The
        // line:column in the arrow line keeps the error actionable.
        let _ = writeln!(
            out,
            "{line_num} | <line contains sensitive material, redacted>"
        );
        let _ = write!(out, "{pad} | ^ {}", redact_label(label));
    } else {
        let _ = writeln!(out, "{line_num} | {line_text}");
        let _ = write!(
            out,
            "{pad} | {}{} {label}",
            " ".repeat(col - 1),
            "^".repeat(underline_len),
        );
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

/// Try to find a span for `field_name` matching `value_hint` across neighbors
/// and peer groups.
fn find_value_anywhere(
    source: &str,
    field_name: &str,
    value_hint: &str,
    label: &str,
) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;

    if let Some(neighbors) = doc.get("neighbors").and_then(|v| v.as_array_of_tables()) {
        for neighbor in neighbors {
            if let Some(span) = match_field_value(neighbor, field_name, value_hint) {
                return Some((span, label.to_string()));
            }
        }
    }

    if let Some(groups) = doc.get("peer_groups").and_then(|v| v.as_table()) {
        for (_, group) in groups {
            if let Some(table) = group.as_table()
                && let Some(span) = match_field_value(table, field_name, value_hint)
            {
                return Some((span, label.to_string()));
            }
        }
    }

    None
}

/// Check if a table has a field matching `value_hint`, returning its span.
fn match_field_value(
    table: &toml_edit::Table,
    field_name: &str,
    value_hint: &str,
) -> Option<Range<usize>> {
    let item = table.get(field_name)?;
    if value_hint.is_empty() || item.to_string().contains(value_hint) {
        item.span()
    } else {
        None
    }
}

/// Find a neighbor by address and optional interface, then look up a field.
fn find_neighbor_field_span(
    source: &str,
    address: &str,
    field_name: &str,
    label: &str,
) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    let neighbors = doc.get("neighbors")?.as_array_of_tables()?;
    for neighbor in neighbors {
        let Some(record_address) = neighbor.get("address").and_then(|item| item.as_str()) else {
            continue;
        };
        let record_interface = neighbor.get("interface").and_then(|item| item.as_str());
        if super::scoped_neighbor_label(record_address, record_interface) == address {
            let mut keys = field_name.split('.');
            let span = keys
                .next()
                .and_then(|first| neighbor.get(first))
                .and_then(|item| keys.try_fold(item, |item, key| item.as_table_like()?.get(key)))
                .and_then(toml_edit::Item::span);
            if let Some(span) = span {
                return Some((span, label.to_string()));
            }
        }
    }
    None
}

/// Find `hold_time` with a specific value.
fn find_hold_time_span(source: &str, value: u16) -> Option<(Range<usize>, String)> {
    let doc = parse_im(source)?;
    let label = "must be 0 or >= 3";
    let target = i64::from(value);

    if let Some(neighbors) = doc.get("neighbors").and_then(|v| v.as_array_of_tables()) {
        for neighbor in neighbors {
            if let Some(item) = neighbor.get("hold_time")
                && item.as_integer() == Some(target)
                && let Some(span) = item.span()
            {
                return Some((span, label.to_string()));
            }
        }
    }

    if let Some(groups) = doc.get("peer_groups").and_then(|v| v.as_table()) {
        for (_, group) in groups {
            if let Some(item) = group.get("hold_time")
                && item.as_integer() == Some(target)
                && let Some(span) = item.span()
            {
                return Some((span, label.to_string()));
            }
        }
    }

    None
}

/// Try to locate a GR-related field from the error reason text.
fn try_gr_field_span(source: &str, reason: &str) -> Option<(Range<usize>, String)> {
    let field = if reason.contains("gr_eor_replay_owners") {
        "gr_eor_replay_owners"
    } else if reason.contains("gr_eor_grace_time") {
        "gr_eor_grace_time"
    } else if reason.contains("gr_peer_restart_time_max") {
        "gr_peer_restart_time_max"
    } else if reason.contains("gr_restart_time") {
        "gr_restart_time"
    } else if reason.contains("gr_stale_routes_time") {
        "gr_stale_routes_time"
    } else if reason.contains("llgr_stale_time") {
        "llgr_stale_time"
    } else {
        return None;
    };
    find_value_anywhere(source, field, "", reason)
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
            assert!(
                rendered.contains("<line contains sensitive material, redacted>"),
                "{field}: {rendered}"
            );
            assert!(rendered.contains("| ^"), "{field}: {rendered}");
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
        let source = "aaa\nbbb\nhold_time = 2\nccc\n";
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
        // serde quotes the value in a plain type error, so md5_password must
        // keep the error kind without it. TCP-AO keys go through an untagged
        // keyring enum whose error names no value; pin that it stays so.
        let expected = Some("^ invalid type: expected a string");
        for (secret, forms, label) in [
            (
                "md5_password = 12345678\n".to_string(),
                &["12345678"][..],
                expected,
            ),
            (
                "md5_password = 1234.5678\n".to_string(),
                &["1234.5678", "1234", "5678"][..],
                expected,
            ),
            (
                format!(
                    "[neighbors.tcp_ao]\nkey = 0x12345678\n{}\n",
                    ao.replace(", ", "\n")
                ),
                hex,
                None,
            ),
            (
                format!("tcp_ao = {{ key = 0x12345678, {ao} }}\n"),
                hex,
                None,
            ),
        ] {
            let source = format!("{neighbor}{secret}");
            let rendered = super::super::Config::load_toml_with_diagnostics(&source, "config.toml")
                .expect_err(&secret);
            for form in forms {
                assert!(!rendered.contains(form), "{form} leaked: {rendered}");
            }
            assert!(rendered.contains("redacted"), "got: {rendered}");
            assert!(rendered.contains("--> config.toml:12:"), "got: {rendered}");
            assert!(rendered.contains("| ^ "), "got: {rendered}");
            if let Some(label) = label {
                assert!(rendered.contains(label), "got: {rendered}");
            }
        }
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
    fn unknown_field_snippet_echoes_non_secret_line() {
        // A typo'd non-secret key must keep the ordinary echoed snippet —
        // the redaction heuristic only fires on secret-shaped keys.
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
holdtime = 90
";
        let err: ConfigError = toml::from_str::<super::super::Config>(source)
            .unwrap_err()
            .into();
        let rendered = render_diagnostic(source, "config.toml", &err).unwrap();
        assert!(rendered.contains("holdtime = 90"), "got: {rendered}");
        assert!(!rendered.contains("redacted"), "got: {rendered}");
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
13 | route_server_clint = true
   | ^^^^^^^^^^^^^^^^^^ unknown field `route_server_clint` in [[neighbors]]; \
did you mean `route_server_client`?"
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
        // Serde's own expected-field list is preserved as the fallback.
        assert!(rendered.contains("expected"), "got: {rendered}");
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
}
