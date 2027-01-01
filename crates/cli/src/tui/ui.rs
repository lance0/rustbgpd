use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};

use crate::commands::neighbor::{
    absent_posture_label, negotiated_families_label, negotiation_status_label,
    next_hop_ownership_label, optional_seconds_label, rfc8212_policy_status_label,
};
use crate::output::{format_as_path, format_duration, neighbor_source_label, neighbor_state_label};
use crate::proto::NeighborState;
use crate::tui::app::{
    App, EditorMode, ExplainState, PrefixEditor, RibPageState, SortColumn, View, neighbor_key,
};
use crate::tui::data::{
    Freshness, RibFamily, RouteEventEntry, RouteEventKind, rib_status_incomplete,
};
use crate::tui::theme::Theme;

/// Text that continues on the next line instead of being cut.
fn wrapped<'a>(text: impl Into<ratatui::text::Text<'a>>) -> Paragraph<'a> {
    Paragraph::new(text).wrap(Wrap { trim: false })
}

/// The widest of `items`, and at least `min`.
fn widest<T>(items: &[T], min: usize, width: impl Fn(&T) -> usize) -> u16 {
    let width = items.iter().map(width).fold(min, usize::max);
    u16::try_from(width).unwrap_or(u16::MAX)
}

/// The columns of a table that fit into `width`. A shortened number reads as
/// another number, so a narrow table leaves out whole columns, in the order
/// of `drop`.
fn fitting_columns<const N: usize>(
    columns: &[Constraint; N],
    drop: &[usize],
    width: u16,
) -> [bool; N] {
    let mut shown = [true; N];
    for &column in drop {
        // One space between columns and two for the "> " marker.
        let used: usize = visible(*columns, &shown)
            .map(|column| match column {
                Constraint::Min(width) | Constraint::Length(width) => usize::from(width) + 1,
                _ => 0,
            })
            .sum();
        if used < usize::from(width) {
            break;
        }
        shown[column] = false;
    }
    shown
}

fn visible<T, const N: usize>(items: [T; N], shown: &[bool; N]) -> impl Iterator<Item = T> {
    items
        .into_iter()
        .zip(shown)
        .filter_map(|(item, shown)| shown.then_some(item))
}

pub fn draw(f: &mut Frame, app: &mut App, theme: &Theme) {
    match app.view.clone() {
        View::PeerTable => draw_main(f, app, theme),
        View::PeerDetail(address) => draw_peer_detail(f, app, &address, theme),
        View::RouteExplorer(peer) => draw_route_explorer(f, app, &peer, theme),
        View::AdvertisedExplain(peer) => draw_advertised_explain(f, app, &peer, theme),
    }

    if app.show_help {
        draw_help_overlay(f, app, theme);
    }
}

fn draw_main(f: &mut Frame, app: &mut App, theme: &Theme) {
    let footer = peer_footer(app, f.area().width, theme);
    let height = u16::try_from(footer.line_count(f.area().width)).unwrap_or(u16::MAX);
    let chunks = if app.show_events {
        Layout::vertical([
            Constraint::Length(3),      // header
            Constraint::Min(5),         // peer table
            Constraint::Length(8),      // events
            Constraint::Length(height), // footer
        ])
        .split(f.area())
    } else {
        Layout::vertical([
            Constraint::Length(3),      // header
            Constraint::Min(5),         // peer table
            Constraint::Length(height), // footer
        ])
        .split(f.area())
    };

    draw_header(f, app, chunks[0], theme);
    draw_peer_table(f, app, chunks[1], theme);

    if app.show_events {
        draw_events(f, app, chunks[2], theme);
        f.render_widget(footer, chunks[3]);
    } else {
        f.render_widget(footer, chunks[2]);
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    let asn = app
        .global
        .as_ref()
        .map(|g| format!("AS {}", g.asn))
        .unwrap_or_else(|| "AS ?".into());
    let rid = app
        .global
        .as_ref()
        .map(|g| format!("rid {}", g.router_id))
        .unwrap_or_else(|| "rid ?".into());
    let uptime = app
        .health
        .as_ref()
        .map(|h| format!("up {}", format_duration(h.uptime_seconds)))
        .unwrap_or_else(|| "up ?".into());
    let peers = format!("peers {}/{}", app.established_count(), app.neighbors.len());
    let routes = format!("routes {}", format_number(app.total_routes() as u64));
    let vrp = app
        .rpki_vrp_count
        .map(|c| format!("VRPs {}", format_number(c)));

    let name = if area.width < 60 { "" } else { "rustbgpd  " };
    // Leave out the least useful part until the rest fits between the corners.
    let mut parts = [
        Some(asn),
        Some(rid),
        Some(uptime),
        Some(peers),
        Some(routes),
        vrp,
    ];
    let mut title = String::new();
    for drop in [None, Some(1), Some(2), Some(5), Some(0)] {
        if let Some(part) = drop {
            parts[part] = None;
        }
        let shown: Vec<_> = parts.iter().flatten().map(String::as_str).collect();
        title = format!(" {name}{} ", shown.join(" | "));
        if title.len() + 2 <= usize::from(area.width) {
            break;
        }
    }

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border));

    let status = if app.connected {
        Span::styled("connected", Style::default().fg(theme.state_established))
    } else {
        let msg = app.last_error.as_deref().unwrap_or("disconnected");
        Span::styled(msg, Style::default().fg(theme.error))
    };

    let mut status_line = vec![Span::raw(" Status: ")];
    let mut stale = Vec::new();
    if !app.health_fresh && app.health.is_some() {
        stale.push("health");
    }
    if app.metrics_freshness == Some(Freshness::Stale) && app.rpki_vrp_count.is_some() {
        stale.push("RPKI");
    }
    if app.neighbors_freshness == Some(Freshness::Stale) {
        stale.push("neighbors");
    }
    if app.global_freshness == Some(Freshness::Unavailable) {
        status_line.push(Span::styled(
            "global unavailable | ",
            Style::default().fg(theme.error),
        ));
    }
    if app.metrics_freshness == Some(Freshness::Unavailable) {
        status_line.push(Span::styled(
            "RPKI unavailable | ",
            Style::default().fg(theme.error),
        ));
    }
    if app.neighbors_freshness == Some(Freshness::Unavailable) {
        status_line.push(Span::styled(
            "neighbors unavailable | ",
            Style::default().fg(theme.error),
        ));
    }
    if let Some(status) = app
        .neighbors_rib_status
        .filter(|status| rib_status_incomplete(status))
    {
        status_line.push(Span::styled(
            format!("neighbors partial (RIB {status}) | "),
            Style::default().fg(theme.state_connecting),
        ));
    }
    if !stale.is_empty() {
        status_line.push(Span::styled(
            format!("stale: {} | ", stale.join(", ")),
            Style::default().fg(theme.state_connecting),
        ));
    }
    status_line.push(status);

    let content = Paragraph::new(Line::from(status_line)).block(block);
    f.render_widget(content, area);
}

fn draw_peer_table(f: &mut Frame, app: &mut App, area: Rect, theme: &Theme) {
    if app.neighbors.is_empty() {
        let block = Block::default()
            .borders(Borders::LEFT | Borders::RIGHT)
            .border_style(Style::default().fg(theme.border));
        let empty = wrapped(empty_peer_message(app))
            .alignment(Alignment::Center)
            .block(block);
        f.render_widget(empty, area);
        return;
    }

    let sort_col = app.sort_column;
    let sort_asc = app.sort_ascending;

    let header_cells = [
        Some(SortColumn::Address),
        Some(SortColumn::Asn),
        Some(SortColumn::State),
        Some(SortColumn::Uptime),
        Some(SortColumn::RxPfx),
        Some(SortColumn::TxPfx),
        Some(SortColumn::UpdateRate),
        Some(SortColumn::Flaps),
        None,
    ]
    .map(|col| {
        let label = match col {
            Some(col) if col == sort_col => {
                let arrow = if sort_asc { "^" } else { "v" };
                format!("{} {arrow}", col.label())
            }
            Some(col) => col.label().to_string(),
            None => "Description".to_string(),
        };
        Cell::from(label).style(
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        )
    });

    let peers = &app.neighbors;
    let identity = widest(peers, 15, |n| {
        n.config
            .as_ref()
            .map_or(0, |c| c.address.len() + c.interface.len() + 1)
    });
    let asn = widest(peers, 7, |n| {
        n.config.as_ref().map_or(0, |c| match c.remote_asn {
            0 => 8, // "external" or "internal"
            asn => asn.ilog10() as usize + 1,
        })
    });
    let received = peers.iter().map(|n| n.prefixes_received).max();
    let sent = peers
        .iter()
        .filter_map(|n| n.observed_prefixes_sent())
        .max();
    let count_width = |count: &Option<u64>| count.map_or(0, |count| format_number(count).len());
    let max_rate = app
        .peer_rates
        .values()
        .map(|rate| rate.updates_per_sec_rx + rate.updates_per_sec_tx)
        .fold(0.0, f64::max);
    let columns = [
        // At 40 columns a long IPv6 address must leave room for the state.
        Constraint::Min(identity.min(area.width.saturating_sub(17))),
        Constraint::Length(asn),
        Constraint::Length(12), // State: "Idle (Admin)"
        Constraint::Length(10), // Uptime
        Constraint::Length(widest(&[received], 8, count_width)),
        Constraint::Length(widest(&[sent], 8, |sent| "~".len() + count_width(sent))),
        Constraint::Length(widest(&[max_rate], 7, |rate| format!("{rate:.1}").len())),
        Constraint::Length(widest(peers, 5, |n| {
            n.flap_count.checked_ilog10().unwrap_or(0) as usize + 1
        })),
        Constraint::Min(10), // Description
    ];
    // Flaps go first, then Upd/s, Description, Uptime, Tx Pfx, Rx Pfx and AS.
    let shown = fitting_columns(
        &columns,
        &[7, 6, 8, 3, 5, 4, 1],
        area.width.saturating_sub(2), // side borders
    );

    // The selected row is always on the screen, so a row further away than the
    // height of the table is off it and needs no text.
    let near = app
        .peer_table_state
        .selected()
        .unwrap_or(app.peer_table_state.offset());
    let rows = peers.iter().enumerate().map(|(index, n)| {
        if index.abs_diff(near) > usize::from(area.height) {
            return Row::new(Vec::<Cell>::new());
        }
        let cfg = n.config.as_ref();
        let identity = neighbor_key(n).unwrap_or_default();
        let asn = cfg.map(crate::output::remote_asn_label).unwrap_or_default();
        let state_label = if !n.stale && n.retention_only == Some(true) {
            Cell::from("Retained")
        } else {
            Cell::from(neighbor_state_label(n))
        };
        let state_color = theme.state_color_with_stale(n.state, n.stale);
        let uptime = format_duration(n.uptime_seconds);
        let rx = format_number(n.prefixes_received);
        // Mirrors `rbgp neighbor`: a missing count is unknown, never zero;
        // `~` marks a grouped member's desired count while its outbound
        // resync is pending.
        let tx = neighbor_tx_label(n);
        let rate = app.peer_update_rate(&identity);
        let rate_str = if rate < 0.05 {
            "0.0".to_string()
        } else {
            format!("{rate:.1}")
        };
        let flaps = n.flap_count.to_string();
        let desc = cfg.map(|c| c.description.as_str()).unwrap_or("");

        let cells = [
            Cell::from(identity),
            Cell::from(asn),
            state_label.style(Style::default().fg(state_color)),
            Cell::from(uptime),
            Cell::from(rx),
            Cell::from(tx),
            Cell::from(rate_str),
            Cell::from(flaps),
            Cell::from(desc.to_string()),
        ];
        Row::new(visible(cells, &shown).collect::<Vec<_>>())
    });

    let block = Block::default()
        .borders(Borders::LEFT | Borders::RIGHT)
        .border_style(Style::default().fg(theme.border));

    let table = Table::new(rows, visible(columns, &shown))
        .header(Row::new(visible(header_cells, &shown)))
        .block(block)
        .row_highlight_style(
            Style::default()
                .fg(theme.highlight)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    f.render_stateful_widget(table, area, &mut app.peer_table_state);
}

fn neighbor_tx_label(n: &NeighborState) -> String {
    match n.observed_prefixes_sent() {
        None => "?".to_string(),
        Some(count) if n.prefixes_sent_pending == Some(true) => {
            format!("~{}", format_number(count))
        }
        Some(count) => format_number(count),
    }
}

fn empty_peer_message(app: &App) -> String {
    match app.neighbors_freshness {
        None => "loading peer inventory".to_string(),
        Some(Freshness::Unavailable) => "peer roster unavailable".to_string(),
        _ if app.neighbors_rib_status.is_some_and(rib_status_incomplete) => {
            format!(
                "0 managed peers; RIB summary {}; retention-only neighbors may be missing",
                app.neighbors_rib_status.unwrap_or("unavailable")
            )
        }
        _ => match (app.dynamic_ranges_freshness, app.dynamic_range_count) {
            (Some(Freshness::Fresh), Some(0)) => {
                "0 active peers; no peers or dynamic ranges configured".to_string()
            }
            (Some(Freshness::Fresh), Some(1)) => {
                "0 active peers; 1 dynamic range configured".to_string()
            }
            (Some(Freshness::Fresh), Some(count)) => {
                format!("0 active peers; {count} dynamic ranges configured")
            }
            (Some(Freshness::Stale), Some(count)) => {
                format!("0 active peers; last known dynamic range count: {count} (stale)")
            }
            _ => "0 active peers; dynamic ranges unavailable".to_string(),
        },
    }
}

fn draw_events(f: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    let block = Block::default()
        .title(" Route Events ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border));

    let inner = block.inner(area);
    f.render_widget(block, area);

    let mut lines = Vec::new();
    if let Some(status) = &app.route_event_stream_status {
        lines.push(Line::styled(
            format!("warning: {status}"),
            Style::default().fg(theme.error),
        ));
    }
    lines.extend(
        app.route_events
            .iter()
            .take((inner.height as usize).saturating_sub(lines.len()))
            .map(|e| {
                let color = theme.event_color(&e.event_type);
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", event_time(e.timestamp_unix_ms)),
                        Style::default().fg(theme.text_dim),
                    ),
                    Span::styled(format!("{:<10}", e.event_type), Style::default().fg(color)),
                    Span::styled(format!("{:<20}", e.prefix), Style::default().fg(theme.text)),
                    Span::styled(route_event_context(e), Style::default().fg(theme.text_dim)),
                ])
            }),
    );

    let paragraph = Paragraph::new(lines);
    f.render_widget(paragraph, inner);
}

/// The events pane is width-bound, so it shows only the time of day from the
/// same UTC rendering `rbgp events` prints (`03:05:14Z`). A time outside what
/// that rendering covers is shown as whole Unix seconds.
fn event_time(timestamp_unix_ms: i64) -> String {
    crate::commands::watch::timestamp_unix_seconds(timestamp_unix_ms)
        .and_then(crate::commands::config::format_unix_utc)
        .and_then(|utc| utc.split_once('T').map(|(_, time)| time.to_string()))
        .unwrap_or_else(|| crate::commands::watch::unix_seconds_string(timestamp_unix_ms))
}

fn route_event_context(event: &RouteEventEntry) -> String {
    if matches!(&event.kind, RouteEventKind::StreamLag) {
        let reason = if event.reason.is_empty() {
            String::new()
        } else {
            format!(" reason={}", event.reason)
        };
        return format!("missed={}{}", event.missed_count, reason);
    }

    let mut fields = vec![format!("from {}", event.peer_address)];
    if !event.previous_peer_address.is_empty() {
        fields.push(format!("previous={}", event.previous_peer_address));
    }
    if !event.target_peer_address.is_empty() {
        fields.push(format!("to={}", event.target_peer_address));
    }
    if !event.reason.is_empty() {
        fields.push(format!("reason={}", event.reason));
    }
    if event.path_id > 0 {
        fields.push(format!("path_id={}", event.path_id));
    }
    fields.join(" ")
}

fn peer_footer(app: &App, width: u16, theme: &Theme) -> Paragraph<'static> {
    let elapsed = app.last_poll.elapsed().as_secs();
    let ago = if elapsed == 0 {
        "just now".to_string()
    } else {
        format!("{elapsed}s ago")
    };

    let events_label = if app.show_events {
        "e Events(on)"
    } else {
        "e Events"
    };

    let left = format!(" q Quit | h Help | {events_label} | s Sort | Enter Detail");
    let right = format!("Last poll: {ago} ");

    let pad = usize::from(width).saturating_sub(left.len() + right.len());
    let line = if pad == 0 {
        format!("{left}\n{right}")
    } else {
        format!("{left}{:pad$}{right}", "")
    };
    wrapped(line).style(Style::default().fg(theme.text_dim))
}

fn draw_peer_detail(f: &mut Frame, app: &mut App, address: &str, theme: &Theme) {
    let Some(neighbor) = app.neighbor(address) else {
        app.return_to_table();
        return;
    };

    let cfg = neighbor.config.as_ref();
    let retained = neighbor.retention_only == Some(true);
    let absent = || absent_posture_label(neighbor).to_string();
    let warning = if app.neighbors_freshness == Some(Freshness::Stale) {
        "stale | "
    } else {
        ""
    };
    let title =
        format!(" {warning}Peer Detail: {address} | r Routes | Esc peer table | j/k scroll ");

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border));

    let inner = block.inner(f.area());
    f.render_widget(block, f.area());

    let state_label = neighbor_state_label(neighbor);
    let state_color = theme.state_color_with_stale(neighbor.state, neighbor.stale);
    let rate = app.peer_update_rate(address);
    let negotiation = negotiation_status_label(neighbor);
    let negotiated_hold = neighbor.negotiated_session.as_ref().map_or_else(
        || negotiation.to_string(),
        |session| optional_seconds_label(session.hold_time_seconds),
    );
    let local_address = neighbor.negotiated_session.as_ref().map_or_else(
        || negotiation.to_string(),
        |session| {
            session
                .local_address
                .clone()
                .unwrap_or_else(|| "unknown".to_string())
        },
    );
    let keepalive = neighbor.negotiated_session.as_ref().map_or_else(
        || negotiation.to_string(),
        |session| optional_seconds_label(session.keepalive_interval_seconds),
    );
    let negotiated_families = neighbor.negotiated_session.as_ref().map_or_else(
        || negotiation.to_string(),
        |session| negotiated_families_label(&session.families),
    );
    let configured_hold =
        cfg.filter(|_| !retained)
            .map_or_else(absent, |config| match config.hold_time {
                0 => "default (no override)".to_string(),
                seconds => format!("{seconds}s"),
            });
    let configured_families = cfg.filter(|_| !retained).map_or_else(absent, |config| {
        if config.families.is_empty() {
            "ipv4_unicast (default)".to_string()
        } else {
            negotiated_families_label(&config.families)
        }
    });
    let peer_group = if retained {
        absent_posture_label(neighbor)
    } else {
        match cfg.map(|config| config.peer_group.as_str()) {
            None => "unknown",
            Some("") => "none",
            Some(group) => group,
        }
    };
    let update_group = if neighbor.update_group.is_empty() {
        "unknown (not exposed or no outbound registration)"
    } else {
        &neighbor.update_group
    };
    let rr_client = if neighbor.route_reflector_client {
        "true"
    } else {
        "false (not configured)"
    };
    let route_server_client = if retained {
        absent()
    } else {
        cfg.map_or_else(
            || "unknown".to_string(),
            |config| config.route_server_client.to_string(),
        )
    };
    let slow_peer = if neighbor.slow_peer {
        "true (queue backlog signal; not a session-health verdict)"
    } else {
        "false (not flagged; not a session-health verdict)"
    };

    let row = |label: &str, value: String, value_style: Style| {
        Line::from(vec![
            Span::styled(
                format!("  {label:<27}"),
                Style::default().fg(theme.text_dim),
            ),
            Span::styled(value, value_style),
        ])
    };
    let text = Style::default().fg(theme.text);
    let section = |label: &str| {
        Line::from(Span::styled(
            format!("  {label}"),
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        ))
    };

    let mut all_lines = vec![
        row(
            "Neighbor:",
            address.to_string(),
            Style::default().fg(theme.header_fg),
        ),
        row(
            "Remote ASN:",
            crate::output::remote_asn_with_session(neighbor)
                .unwrap_or_else(|| "unknown".to_string()),
            text,
        ),
        row(
            "Description:",
            if retained {
                absent()
            } else {
                cfg.map(|config| config.description.clone())
                    .unwrap_or_default()
            },
            text,
        ),
        row("Source:", neighbor_source_label(neighbor), text),
        row("State:", state_label, Style::default().fg(state_color)),
        row("Uptime:", format_duration(neighbor.uptime_seconds), text),
        row("Configured Hold Time:", configured_hold, text),
        row("Negotiation:", negotiation.to_string(), text),
        row("Local Address:", local_address, text),
        row("Negotiated Hold Time:", negotiated_hold, text),
        row("Keepalive Interval:", keepalive, text),
        row("Configured Families:", configured_families, text),
        row("Negotiated Families:", negotiated_families, text),
        Line::from(""),
        row(
            "Prefixes Rx:",
            format_number(neighbor.prefixes_received),
            text,
        ),
        row(
            "Prefixes Tx:",
            match neighbor.observed_prefixes_sent() {
                None => "?".to_string(),
                Some(count) if neighbor.prefixes_sent_pending == Some(true) => {
                    format!("{} (pending outbound resync)", format_number(count))
                }
                Some(count) => format_number(count),
            },
            text,
        ),
        row(
            "Updates Rx:",
            format_number(neighbor.updates_received),
            text,
        ),
        row("Updates Tx:", format_number(neighbor.updates_sent), text),
        row("Update Rate:", format!("{rate:.1}/s"), text),
        row(
            "Notifications Rx:",
            neighbor.notifications_received.to_string(),
            text,
        ),
        row(
            "Notifications Tx:",
            neighbor.notifications_sent.to_string(),
            text,
        ),
        row(
            "Flap Count:",
            neighbor.flap_count.to_string(),
            Style::default().fg(if neighbor.flap_count > 0 {
                theme.state_down
            } else {
                theme.text
            }),
        ),
    ];
    if let Some(local_asn) = cfg.filter(|_| !retained).and_then(|c| c.local_asn) {
        let label = match cfg
            .and_then(|c| c.local_asn_mode.as_deref())
            .filter(|m| !m.is_empty())
        {
            Some(mode) => format!("{local_asn} ({mode})"),
            None => local_asn.to_string(),
        };
        all_lines.insert(2, row("Local ASN:", label, text));
    }
    if !neighbor.last_error.is_empty() {
        all_lines.push(row(
            "Last Error:",
            neighbor.last_error.clone(),
            Style::default().fg(theme.error),
        ));
    }
    all_lines.push(Line::from(""));
    all_lines.extend([
        row("Peer Group:", peer_group.to_string(), text),
        row("Update Group:", update_group.to_string(), text),
        row("RR Client:", rr_client.to_string(), text),
        row("Route Server Client:", route_server_client, text),
        row("Slow Peer:", slow_peer.to_string(), text),
        Line::from(""),
        section("Effective Posture:"),
    ]);
    if let Some(posture) = neighbor.effective_posture.as_ref() {
        all_lines.extend([
            row(
                "  NEXT_HOP Ownership:",
                next_hop_ownership_label(posture.next_hop_ownership).to_string(),
                text,
            ),
            row(
                "  Interpret RFC 1997:",
                posture.interpret_rfc1997.to_string(),
                text,
            ),
            row(
                "  Accept OV State from eBGP:",
                posture
                    .accept_origin_validation_state
                    .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                text,
            ),
            row(
                "  RS Control Communities:",
                posture.rs_control_communities.to_string(),
                text,
            ),
            row(
                "  ORR Vantage:",
                posture.orr_vantage.as_deref().unwrap_or("none").to_string(),
                text,
            ),
        ]);
    } else {
        for label in [
            "  NEXT_HOP Ownership:",
            "  Interpret RFC 1997:",
            "  Accept OV State from eBGP:",
            "  RS Control Communities:",
            "  ORR Vantage:",
        ] {
            all_lines.push(row(label, absent_posture_label(neighbor).to_string(), text));
        }
    }
    all_lines.extend([
        Line::from(""),
        section("RFC 8212 Policy:"),
        row(
            "  Import:",
            rfc8212_policy_status_label(neighbor.rfc8212_import_policy).to_string(),
            text,
        ),
        row(
            "  Export:",
            rfc8212_policy_status_label(neighbor.rfc8212_export_policy).to_string(),
            text,
        ),
        Line::from(""),
    ]);
    if neighbor.outbound_prefix_limits.is_empty() {
        all_lines.push(row(
            "Outbound Prefix Limits:",
            "unknown (not exposed or no outbound registration)".to_string(),
            text,
        ));
    } else {
        all_lines.push(section("Outbound Prefix Limits:"));
        for limit in &neighbor.outbound_prefix_limits {
            let limit_label = limit
                .limit
                .map_or_else(|| "unlimited".to_string(), |value| value.to_string());
            let usage = if limit.usage == u64::MAX {
                "unknown".to_string()
            } else {
                limit.usage.to_string()
            };
            let headroom = match (limit.limit, limit.headroom) {
                (None, _) => "not applicable".to_string(),
                (Some(_), Some(value)) if limit.usage != u64::MAX => value.to_string(),
                (Some(_), _) => "unknown".to_string(),
            };
            let reason = limit
                .reason
                .as_deref()
                .map_or_else(String::new, |reason| format!(" reason={reason}"));
            all_lines.push(Line::from(Span::styled(
                format!(
                    "  Outbound {}: usage={} limit={limit_label} headroom={headroom} blocking={}{}",
                    limit.family, usage, limit.blocking, reason
                ),
                Style::default().fg(if limit.blocking {
                    theme.error
                } else {
                    theme.text
                }),
            )));
        }
    }

    let paragraph = wrapped(all_lines);
    app.set_detail_layout(paragraph.line_count(inner.width), usize::from(inner.height));
    let scroll = u16::try_from(app.detail_scroll).unwrap_or(u16::MAX);
    f.render_widget(paragraph.scroll((scroll, 0)), inner);
}

fn draw_route_explorer(f: &mut Frame, app: &mut App, peer: &str, theme: &Theme) {
    let scope = if app.rib_view.peer_scoped() {
        format!("peer {peer}")
    } else {
        format!("global | explain target {peer}")
    };
    let filter = app.rib_filter.map_or_else(
        || "no filter".to_string(),
        |filter| format!("filter {}", filter.label()),
    );
    let block = Block::default()
        .title(format!(
            " Routes: {} | {scope} | {} | {filter} ",
            app.rib_view.label(),
            app.rib_family.label()
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border));
    let inner = block.inner(f.area());
    f.render_widget(block, f.area());
    let dim = Style::default().fg(theme.text_dim);
    let header_style = Style::default()
        .fg(theme.header_fg)
        .add_modifier(Modifier::BOLD);
    let highlight = Style::default()
        .fg(theme.highlight)
        .add_modifier(Modifier::BOLD);
    let notice = app
        .rib_notice
        .map_or(String::new(), |notice| format!(" | {notice}"));
    let row = app.rib_table_state.selected().map_or(0, |i| i + 1);
    let view_lower = app.rib_view.label().to_ascii_lowercase();

    let status = match app.rib_page.as_ref() {
        Some(RibPageState::Ready(page)) => format!(
            "row {row}/{} | server page {} | table now {} | version {}{notice}",
            page.routes.len(),
            app.rib_previous_tokens.len() + 1,
            page.total_count,
            page.page_version.as_ref().map_or_else(
                || "unreported".to_string(),
                |version| format!("{}.{}", version.epoch, version.generation)
            ),
        ),
        Some(RibPageState::Rejected { page, retained }) => format!(
            "row {row}/{} | page 1 of 1 | matched {} of {retained} retained (cap {}) | evictions {}{notice}",
            page.routes.len(),
            page.routes.len(),
            page.capacity,
            page.evictions_since_reset
                .map_or_else(|| "unknown".to_string(), |count| count.to_string()),
        ),
        _ => String::new(),
    };
    let explain_hint = if app.rib_view.explains_rows() {
        "Enter Explain"
    } else {
        "Enter n/a (row explain from Best; use e)"
    };
    let keys = format!(
        "v View | f Family | / Filter | e Explain prefix | Space/PgDn screen | n/p server page | {explain_hint} | r Refresh | Esc Back"
    );
    let status = wrapped(status).style(dim);
    let keys = wrapped(keys).style(dim);
    let height = |text: &Paragraph| {
        let lines = u16::try_from(text.line_count(inner.width)).unwrap_or(u16::MAX);
        Constraint::Length(lines.clamp(1, (inner.height / 4).max(1)))
    };
    let [body, status_area, keys_area] =
        Layout::vertical([Constraint::Min(1), height(&status), height(&keys)]).areas(inner);
    // One header row; the rest are data rows Space/PgDn move across.
    app.set_rib_layout(usize::from(body.height.saturating_sub(1)));

    match app.rib_page.as_ref() {
        Some(RibPageState::Loading) | None => {
            f.render_widget(Paragraph::new("Loading routes..."), body)
        }
        Some(RibPageState::Error(message)) => f.render_widget(
            wrapped(message.as_str()).style(Style::default().fg(theme.error)),
            body,
        ),
        Some(RibPageState::Ready(page)) => {
            if page.routes.is_empty() {
                let message = match (page.total_count, app.rib_filter) {
                    (0, Some(filter)) => {
                        format!("No {view_lower} routes match {}", filter.label())
                    }
                    (0, None) => format!("No {view_lower} routes"),
                    _ => "Empty page".to_string(),
                };
                f.render_widget(wrapped(message), body);
            } else {
                let routes = &page.routes;
                let columns = [
                    Constraint::Min(widest(routes, 16, |r| r.prefix.len() + "/128".len())),
                    Constraint::Min(widest(routes, 13, |r| r.next_hop.len())),
                    Constraint::Min(widest(routes, 13, |r| r.peer_address.len())),
                    Constraint::Min(
                        widest(routes, 12, |r| format_as_path(&r.as_path).len()).min(24),
                    ),
                    Constraint::Length(10),
                    Constraint::Length(widest(routes, 9, |r| {
                        optional_u32(r.local_pref_attr).len()
                    })),
                    Constraint::Length(widest(routes, 7, |r| optional_u32(r.med_attr).len())),
                    Constraint::Length(9),
                    Constraint::Length(8),
                ];
                // PathID goes first, then MED, LocalPref, ASPA, RPKI, AS Path,
                // Source Peer and Next Hop.
                let shown = fitting_columns(&columns, &[4, 6, 5, 8, 7, 3, 2, 1], body.width);
                let rows = routes.iter().map(|route| {
                    let cells = [
                        Cell::from(format!("{}/{}", route.prefix, route.prefix_length)),
                        Cell::from(route.next_hop.clone()),
                        Cell::from(route.peer_address.clone()),
                        Cell::from(format_as_path(&route.as_path)),
                        Cell::from(if route.path_id == 0 {
                            String::new()
                        } else {
                            route.path_id.to_string()
                        }),
                        Cell::from(optional_u32(route.local_pref_attr)),
                        Cell::from(optional_u32(route.med_attr)),
                        Cell::from(route.validation_state.clone()),
                        Cell::from(route.aspa_state.clone()),
                    ];
                    Row::new(visible(cells, &shown))
                });
                let headers = [
                    "Prefix",
                    "Next Hop",
                    "Source Peer",
                    "AS Path",
                    "PathID",
                    "LocalPref",
                    "MED",
                    "RPKI",
                    "ASPA",
                ];
                let table = Table::new(rows, visible(columns, &shown))
                    .header(Row::new(visible(headers, &shown)).style(header_style))
                    .row_highlight_style(highlight)
                    .highlight_symbol("> ");
                f.render_stateful_widget(table, body, &mut app.rib_table_state);
            }
        }
        Some(RibPageState::Rejected { page, retained }) => {
            if !page.retention_enabled {
                f.render_widget(
                    wrapped(
                        "Rejected-route retention is disabled for this peer ([policy.reject_retention])",
                    ),
                    body,
                );
            } else if page.routes.is_empty() {
                let message = if *retained == 0 {
                    "No retained rejected routes".to_string()
                } else {
                    format!(
                        "No retained rejected routes match {}{}",
                        app.rib_family.label(),
                        app.rib_filter
                            .map_or(String::new(), |filter| format!(" {}", filter.label()))
                    )
                };
                f.render_widget(wrapped(message), body);
            } else {
                let routes = &page.routes;
                let columns = [
                    Constraint::Min(widest(routes, 16, |r| r.prefix.len() + "/128".len())),
                    Constraint::Length(10),
                    Constraint::Min(widest(routes, 14, |r| r.reason.len())),
                    Constraint::Min(widest(routes, 14, |r| r.reason_detail.len()).min(24)),
                    Constraint::Min(widest(routes, 13, |r| r.next_hop.len())),
                    Constraint::Length(9),
                    Constraint::Length(10),
                    Constraint::Min(widest(routes, 12, |r| r.as_path.len()).min(24)),
                ];
                // PathID goes first, then ASPA, RPKI, AS Path, Next Hop and
                // Detail.
                let shown = fitting_columns(&columns, &[1, 6, 5, 7, 4, 3], body.width);
                let rows = routes.iter().map(|route| {
                    let cells = [
                        Cell::from(format!("{}/{}", route.prefix, route.prefix_length)),
                        Cell::from(route.path_id.to_string()),
                        Cell::from(route.reason.clone()),
                        Cell::from(rejected_cell(&route.reason_detail)),
                        Cell::from(rejected_cell(&route.next_hop)),
                        Cell::from(rejected_cell(&route.rpki_validation)),
                        Cell::from(rejected_cell(&route.aspa_validation)),
                        Cell::from(route.as_path.clone()),
                    ];
                    Row::new(visible(cells, &shown))
                });
                let headers = [
                    "Prefix", "PathID", "Reason", "Detail", "Next Hop", "RPKI", "ASPA", "AS Path",
                ];
                let table = Table::new(rows, visible(columns, &shown))
                    .header(Row::new(visible(headers, &shown)).style(header_style))
                    .row_highlight_style(highlight)
                    .highlight_symbol("> ");
                f.render_stateful_widget(table, body, &mut app.rib_table_state);
            }
        }
    }

    f.render_widget(status, status_area);
    f.render_widget(keys, keys_area);

    if let Some(editor) = app.rib_editor.as_ref() {
        draw_prefix_editor(f, editor, app, peer, theme);
    }
}

fn rejected_cell(value: &str) -> String {
    if value.is_empty() {
        "-".to_string()
    } else {
        value.to_string()
    }
}

fn draw_prefix_editor(f: &mut Frame, editor: &PrefixEditor, app: &App, peer: &str, theme: &Theme) {
    let dim = Style::default().fg(theme.text_dim);
    let text = Style::default().fg(theme.text);
    let (before, after) = editor.input.split_at(editor.cursor);
    let input_line = Line::from(vec![
        Span::styled("> ", dim),
        Span::styled(before, text),
        Span::styled("\u{2502}", Style::default().fg(theme.accent)),
        Span::styled(after, text),
    ]);
    let options = match editor.mode {
        EditorMode::Filter => Line::styled(
            format!(
                "[{}] longer prefixes (Tab)",
                if editor.longer { "x" } else { " " }
            ),
            text,
        ),
        EditorMode::Explain => Line::styled(
            "Runs ExplainAdvertisedRoute even when the prefix is absent from Adj-RIB-Out",
            dim,
        ),
    };
    let family = app.rib_family;
    let example = match family {
        RibFamily::Ipv4Unicast => "203.0.113.0/24",
        RibFamily::Ipv6Unicast => "2001:db8::/32",
    };
    let status = match &editor.error {
        Some(error) => Line::styled(error.clone(), Style::default().fg(theme.error)),
        None => Line::styled(
            format!("exact {} prefix, e.g. {example}", family.label()),
            dim,
        ),
    };
    let hint = match editor.mode {
        EditorMode::Filter => "Enter apply (empty clears) | Esc cancel",
        EditorMode::Explain if matches!(app.rib_page, Some(RibPageState::Loading)) => {
            "Page loading; press Enter when ready | Esc cancel"
        }
        EditorMode::Explain => "Enter explain | Esc cancel",
    };
    let content = wrapped(vec![
        input_line,
        options,
        status,
        Line::from(""),
        Line::styled(hint, dim),
    ]);

    let area = f.area();
    let width = 64.min(area.width.saturating_sub(2));
    if width < 24 || area.height < 7 {
        return;
    }
    let height = u16::try_from(content.line_count(width - 2) + 2).unwrap_or(u16::MAX);
    let modal = area.centered(Constraint::Length(width), Constraint::Length(height));
    f.render_widget(Clear, modal);
    let title = match editor.mode {
        EditorMode::Filter => " Prefix filter ".to_string(),
        EditorMode::Explain => format!(" Explain prefix to {peer} "),
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let inner = block.inner(modal);
    f.render_widget(block, modal);
    f.render_widget(content, inner);
}

fn draw_advertised_explain(f: &mut Frame, app: &mut App, peer: &str, theme: &Theme) {
    let block = Block::default()
        .title(format!(" Advertised Route Explain | target {peer} "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border));
    let inner = block.inner(f.area());
    f.render_widget(block, f.area());
    let mut lines = match app.explain.as_ref() {
        Some(ExplainState::Loading) | None => vec![Line::from("Loading route explanation...")],
        Some(ExplainState::Error(message)) => vec![Line::styled(
            message.clone(),
            Style::default().fg(theme.error),
        )],
        Some(ExplainState::Ready(explain)) => explain_lines(explain, theme),
    };
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "j/k/Pg/Home/End Scroll | Esc Back",
        Style::default().fg(theme.text_dim),
    ));
    let paragraph = wrapped(lines);
    app.set_explain_layout(paragraph.line_count(inner.width), usize::from(inner.height));
    f.render_widget(
        paragraph.scroll((u16::try_from(app.explain_scroll).unwrap_or(u16::MAX), 0)),
        inner,
    );
}

fn explain_lines(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
    theme: &Theme,
) -> Vec<Line<'static>> {
    let normalized = crate::commands::rib::explain_to_json(explain);
    let decision = match normalized.decision.as_str() {
        "advertise" => "Advertise",
        "deny" => "Deny",
        "no_best_route" => "No Best Route",
        "unsupported_family" => "Unsupported",
        _ => "Unspecified",
    };
    let mut lines = vec![
        Line::styled(
            format!("Decision: {decision}"),
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        ),
        Line::from(format!("Peer: {}", normalized.peer_address)),
        Line::from(format!("Prefix: {}", normalized.prefix)),
    ];
    if !normalized.rd.is_empty() {
        lines.push(Line::from(format!("RD: {}", normalized.rd)));
    }
    if let Some(source) = normalized.source.as_ref() {
        lines.push(Line::from(format!(
            "Source path: {} inbound path ID {}",
            source.peer_address, source.path_id
        )));
    }
    if !normalized.route_peer_address.is_empty() {
        lines.push(Line::from(format!(
            "Route peer: {}",
            normalized.route_peer_address
        )));
    }
    if !normalized.route_type.is_empty() {
        lines.push(Line::from(format!("Route type: {}", normalized.route_type)));
    }
    if !normalized.next_hop.is_empty() {
        lines.push(Line::from(format!("Next hop: {}", normalized.next_hop)));
    }
    if let Some(path_id) = crate::commands::rib::advertised_path_id_line(explain) {
        lines.push(Line::from(path_id));
    }
    if let Some(group) = normalized.update_group_id {
        lines.push(Line::from(format!("Update group: {group}")));
    }
    if !normalized.orr_vantage.is_empty() {
        lines.push(Line::from(format!(
            "ORR vantage: {}",
            normalized.orr_vantage
        )));
    }
    if !normalized.orr_candidates.is_empty() {
        lines.push(Line::styled(
            "ORR candidates (per-vantage best first)",
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        ));
        lines.extend(normalized.orr_candidates.iter().map(|candidate| {
            Line::from(format!(
                "  {} next-hop {} cost={}{}",
                candidate.peer_address,
                candidate.next_hop,
                crate::commands::rib::orr_cost_label(candidate.cost),
                if candidate.selected {
                    " (selected)"
                } else {
                    ""
                }
            ))
        }));
    }
    lines.push(Line::from(format!(
        "Adj-RIB-Out sync: {}",
        if normalized.already_advertised {
            "already advertised"
        } else {
            "not already advertised"
        }
    )));
    if !normalized.reasons.is_empty() {
        lines.push(Line::styled(
            "Reasons",
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        ));
        lines.extend(
            normalized
                .reasons
                .iter()
                .map(|r| Line::from(format!("  {}: {}", r.code, r.message))),
        );
    }
    if !normalized.gates.is_empty() {
        lines.push(Line::styled(
            "Export gates",
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        ));
        lines.extend(normalized.gates.iter().map(|g| {
            Line::from(format!(
                "  {} | {} | {} | {}",
                g.gate, g.verdict, g.code, g.detail
            ))
        }));
    }
    {
        let m = &normalized.modifications;
        let mut mods = Vec::new();
        if let Some(v) = m.set_local_pref {
            mods.push(format!("local-pref={v}"));
        }
        if let Some(v) = m.set_med {
            mods.push(format!("MED={v}"));
        }
        if !m.set_next_hop.is_empty() {
            mods.push(format!("next-hop={}", m.set_next_hop));
        }
        if !m.communities_add.is_empty() {
            mods.push(format!("communities+={}", m.communities_add.join(",")));
        }
        if !m.communities_remove.is_empty() {
            mods.push(format!("communities-={}", m.communities_remove.join(",")));
        }
        if !m.extended_communities_add.is_empty() {
            mods.push(format!(
                "extended-communities+={}",
                m.extended_communities_add.join(",")
            ));
        }
        if !m.extended_communities_remove.is_empty() {
            mods.push(format!(
                "extended-communities-={}",
                m.extended_communities_remove.join(",")
            ));
        }
        if !m.large_communities_add.is_empty() {
            mods.push(format!(
                "large-communities+={}",
                m.large_communities_add.join(",")
            ));
        }
        if !m.large_communities_remove.is_empty() {
            mods.push(format!(
                "large-communities-={}",
                m.large_communities_remove.join(",")
            ));
        }
        if !m.as_path_prepend.is_empty() {
            mods.push(format!(
                "prepend={}",
                crate::output::format_as_path(&m.as_path_prepend)
            ));
        }
        if !mods.is_empty() {
            lines.push(Line::styled(
                "Modifications",
                Style::default()
                    .fg(theme.header_fg)
                    .add_modifier(Modifier::BOLD),
            ));
            lines.extend(mods.into_iter().map(|m| Line::from(format!("  {m}"))));
        }
    }
    lines
}

fn draw_help_overlay(f: &mut Frame, app: &mut App, theme: &Theme) {
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  rbgp top — Live TUI Dashboard",
            Style::default()
                .fg(theme.header_fg)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("  q / Ctrl-C  ", Style::default().fg(theme.accent)),
            Span::styled("Quit", Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("  h           ", Style::default().fg(theme.accent)),
            Span::styled("Toggle this help", Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("  e           ", Style::default().fg(theme.accent)),
            Span::styled(
                "Toggle route events panel (peer table)",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  s           ", Style::default().fg(theme.accent)),
            Span::styled("Cycle sort column", Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("  S           ", Style::default().fg(theme.accent)),
            Span::styled("Reverse sort direction", Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("  j / Down    ", Style::default().fg(theme.accent)),
            Span::styled("Select next peer", Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("  k / Up      ", Style::default().fg(theme.accent)),
            Span::styled("Select previous peer", Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("  Enter       ", Style::default().fg(theme.accent)),
            Span::styled(
                "Show peer detail / explain selected Best row",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  r           ", Style::default().fg(theme.accent)),
            Span::styled(
                "Open Routes from peer detail / refresh explorer",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  v / f       ", Style::default().fg(theme.accent)),
            Span::styled(
                "Cycle Best/Received/Advertised/Rejected / toggle IPv4/IPv6",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  / and e     ", Style::default().fg(theme.accent)),
            Span::styled(
                "Exact prefix filter / explain a typed prefix (route explorer)",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Space/PgDn  ", Style::default().fg(theme.accent)),
            Span::styled(
                "Move one screen within the server page",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  n / p       ", Style::default().fg(theme.accent)),
            Span::styled(
                "Next / previous server page",
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Esc         ", Style::default().fg(theme.accent)),
            Span::styled(
                "Back one view / cancel editor",
                Style::default().fg(theme.text),
            ),
        ]),
    ];

    let screen = f.area();
    let width = (screen.width * 3 / 5).max(78).min(screen.width);
    let inner_width = width.saturating_sub(2);
    let content = wrapped(lines);
    let rows = content.line_count(inner_width);
    // Keep one footer row visible for the close/scroll controls; the help
    // text scrolls inside the remaining inner height when it does not fit.
    let wanted = u16::try_from(rows + 3).unwrap_or(u16::MAX);
    let height = (screen.height * 3 / 4).max(wanted).min(screen.height);
    let area = screen.centered(Constraint::Length(width), Constraint::Length(height));
    let block = Block::default()
        .title(" Help ")
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    f.render_widget(Clear, area);
    let inner = block.inner(area);
    let page = usize::from(inner.height.saturating_sub(1));
    let max_scroll = rows.saturating_sub(page);
    app.help_page_height = page;
    app.help_max_scroll = max_scroll;
    app.help_scroll = app.help_scroll.min(max_scroll);
    f.render_widget(block, area);
    if inner.height > 0 {
        let content_area = Rect::new(inner.x, inner.y, inner.width, inner.height - 1);
        let scroll = u16::try_from(app.help_scroll).unwrap_or(u16::MAX);
        f.render_widget(content.scroll((scroll, 0)), content_area);
        let prompt = if max_scroll > 0 {
            "  j/k PgUp/PgDn scroll; Esc closes"
        } else {
            "  Press any key to close"
        };
        let footer = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                prompt,
                Style::default().fg(theme.text_dim),
            ))),
            footer,
        );
    }
}

fn format_number(n: u64) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(',');
        }
        result.push(c);
    }
    result.chars().rev().collect()
}

fn optional_u32(value: Option<u32>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{
        ExplainDecision, ExportGateVerdict, GlobalState, HealthResponse, NeighborConfig,
        NeighborState,
    };
    use crate::tui::data::DataSnapshot;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn monochrome_retains_text_bold_and_selection() {
        let mut app = App::new();
        app.on_data(snapshot(vec![safety_neighbor()], Freshness::Fresh));
        app.peer_table_state.select(Some(0));
        let mut terminal = Terminal::new(TestBackend::new(160, 24)).unwrap();
        terminal
            .draw(|frame| draw(frame, &mut app, &Theme::monochrome()))
            .unwrap();
        let cells = &terminal.backend().buffer().content;
        assert!(cells.iter().all(|cell| {
            cell.fg == ratatui::style::Color::Reset && cell.bg == ratatui::style::Color::Reset
        }));
        assert!(
            cells
                .iter()
                .any(|cell| { cell.symbol() == "N" && cell.modifier.contains(Modifier::BOLD) })
        );
        let text = cells.iter().map(|cell| cell.symbol()).collect::<String>();
        assert!(text.contains("Neighbor"));
        assert!(text.contains("> "), "selected row remains identifiable");
    }

    #[test]
    fn test_format_number() {
        assert_eq!(format_number(0), "0");
        assert_eq!(format_number(1), "1");
        assert_eq!(format_number(999), "999");
        assert_eq!(format_number(1000), "1,000");
        assert_eq!(format_number(12345), "12,345");
        assert_eq!(format_number(1234567), "1,234,567");
    }

    #[test]
    fn optional_route_attributes_distinguish_absent_from_explicit_zero() {
        assert_eq!(optional_u32(None), "-");
        assert_eq!(optional_u32(Some(0)), "0");
    }

    /// Red proof: restoring the source-only event row, storing the primary
    /// status in the bounded route rows, or printing the raw epoch timestamp
    /// removes these strings from the real rendered event panel.
    #[test]
    fn event_panel_test_backend_renders_context_lag_and_primary_status() {
        let mut app = App::new();
        app.show_events = true;
        app.on_data(snapshot(Vec::new(), Freshness::Fresh));
        app.on_route_event(crate::tui::data::RouteEventUpdate::StreamStatus(Some(
            "route event stream error: primary unavailable; retrying".into(),
        )));
        let lag = |missed_count| RouteEventEntry {
            kind: RouteEventKind::StreamLag,
            timestamp_unix_ms: 1_790_132_715_250,
            event_type: "stream_lagged".into(),
            prefix: String::new(),
            peer_address: String::new(),
            previous_peer_address: String::new(),
            target_peer_address: String::new(),
            reason: "receiver_lagged".into(),
            path_id: 0,
            missed_count,
        };
        app.on_route_event(crate::tui::data::RouteEventUpdate::Event(lag(7)));
        app.on_route_event(crate::tui::data::RouteEventUpdate::Event(lag(0)));
        app.on_route_event(crate::tui::data::RouteEventUpdate::Event(RouteEventEntry {
            kind: RouteEventKind::Route,
            timestamp_unix_ms: 1_790_132_714_999,
            event_type: "policy_filtered".into(),
            prefix: "203.0.113.0/24".into(),
            peer_address: "192.0.2.1".into(),
            previous_peer_address: "192.0.2.2".into(),
            target_peer_address: "192.0.2.3".into(),
            reason: "policy_denied".into(),
            path_id: 77,
            missed_count: 0,
        }));
        let mut terminal = Terminal::new(TestBackend::new(180, 18)).unwrap();
        terminal
            .draw(|frame| draw(frame, &mut app, &Theme::default()))
            .unwrap();
        let rendered = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();

        assert!(rendered.contains("route event stream error: primary unavailable; retrying"));
        assert!(rendered.contains(
            "from 192.0.2.1 previous=192.0.2.2 to=192.0.2.3 reason=policy_denied path_id=77"
        ));
        assert!(rendered.contains("missed=7 reason=receiver_lagged"));
        assert!(rendered.contains("missed=0 reason=receiver_lagged"));
        assert!(rendered.contains("[03:05:14Z] policy_filtered"));
        assert!(!rendered.contains("1790132714"));
        assert!(rendered.contains("[03:05:15Z] stream_lagged"));
        assert_eq!(event_time(253_402_300_799_999), "23:59:59Z");
        assert_eq!(event_time(253_402_300_800_000), "253402300800");
        assert_eq!(event_time(-1), "-1");
    }

    /// Load-bearing: the shared label and a State column wide enough for it.
    /// Plain `format_state_with_stale` drops the suffix; an 11-cell column
    /// cuts it to `Idle (Crash`.
    #[test]
    fn peer_table_shows_who_holds_a_neighbor_down() {
        let rendered = rendered_snapshot(snapshot(
            vec![NeighborState {
                config: Some(NeighborConfig {
                    address: "192.0.2.2".into(),
                    remote_asn: 65002,
                    ..Default::default()
                }),
                state: crate::proto::SessionState::Idle as i32,
                admin_state: crate::proto::NeighborAdminState::SessionCrashLatched as i32,
                ..Default::default()
            }],
            Freshness::Fresh,
        ));
        assert!(rendered.contains("Idle (Crash)"), "{rendered}");
    }

    #[test]
    fn peer_table_fits_retention_only_state() {
        for (stale, expected) in [(false, "Retained"), (true, "Stale")] {
            let rendered = rendered_snapshot(snapshot(
                vec![NeighborState {
                    config: Some(NeighborConfig {
                        address: "198.51.100.2".into(),
                        remote_asn: 65003,
                        ..Default::default()
                    }),
                    state: crate::proto::SessionState::Idle as i32,
                    retention_only: Some(true),
                    stale,
                    ..Default::default()
                }],
                Freshness::Fresh,
            ));
            assert!(rendered.contains(expected), "{rendered}");
            assert!(!rendered.contains("Idle"), "{rendered}");
        }
    }

    fn snapshot(neighbors: Vec<NeighborState>, freshness: Freshness) -> DataSnapshot {
        DataSnapshot {
            global: Some(GlobalState {
                asn: 65001,
                router_id: "10.0.0.1".into(),
                ..Default::default()
            }),
            global_freshness: Freshness::Fresh,
            health: Some(HealthResponse {
                healthy: true,
                ..Default::default()
            }),
            health_fresh: true,
            neighbors,
            neighbors_freshness: freshness,
            neighbors_rib_status: "available",
            dynamic_range_count: Some(0),
            dynamic_ranges_freshness: Freshness::Fresh,
            rpki_vrp_count: None,
            metrics_freshness: Freshness::Fresh,
            error: None,
        }
    }

    fn rendered_snapshot(snapshot: DataSnapshot) -> String {
        let mut app = App::new();
        app.on_data(snapshot);
        let mut terminal = Terminal::new(TestBackend::new(130, 8)).unwrap();
        terminal
            .draw(|frame| draw(frame, &mut app, &Theme::default()))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn rendered_peer_table(with_neighbor: bool, freshness: Freshness) -> String {
        let neighbors = if with_neighbor {
            vec![NeighborState {
                config: Some(NeighborConfig {
                    address: "fe80::1".into(),
                    interface: "eth0".into(),
                    remote_asn: 64512,
                    description: "route-server member".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }]
        } else {
            Vec::new()
        };
        let mut app = App::new();
        app.on_data(snapshot(neighbors, Freshness::Fresh));
        if freshness != Freshness::Fresh {
            app.on_data(snapshot(Vec::new(), freshness));
        }
        let mut terminal = Terminal::new(TestBackend::new(130, 8)).unwrap();
        terminal
            .draw(|frame| draw(frame, &mut app, &Theme::default()))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn safety_neighbor() -> NeighborState {
        NeighborState {
            config: Some(NeighborConfig {
                address: "192.0.2.2".into(),
                remote_asn: 65002,
                description: "route-server and reflector client".into(),
                hold_time: 90,
                families: vec!["ipv4_unicast".into(), "ipv6_unicast".into()],
                peer_group: "edge-clients".into(),
                route_server_client: true,
                ..Default::default()
            }),
            state: crate::proto::SessionState::Established as i32,
            uptime_seconds: 3600,
            prefixes_received: 11,
            prefixes_sent: Some(12),
            updates_received: 13,
            updates_sent: 14,
            notifications_received: 1,
            notifications_sent: 2,
            flap_count: 3,
            route_reflector_client: true,
            slow_peer: true,
            is_dynamic: true,
            accepted_dynamic_range: Some(crate::proto::AcceptedDynamicNeighborRange {
                prefix: "192.0.2.0/24".into(),
                peer_group: "edge-clients".into(),
            }),
            update_group: "group:7".into(),
            negotiation_available: Some(true),
            negotiated_session: Some(crate::proto::NegotiatedSessionState {
                local_address: Some("127.0.0.1".into()),
                hold_time_seconds: Some(30),
                keepalive_interval_seconds: Some(10),
                families: vec!["ipv4_unicast".into()],
                ..Default::default()
            }),
            effective_posture: Some(crate::proto::EffectiveNeighborPosture {
                next_hop_ownership: crate::proto::NextHopOwnershipMode::StrictPeer as i32,
                interpret_rfc1997: true,
                accept_origin_validation_state: Some(false),
                rs_control_communities: false,
                orr_vantage: Some("pop-a".into()),
            }),
            rfc8212_import_policy: crate::proto::Rfc8212PolicyStatus::Present as i32,
            rfc8212_export_policy: crate::proto::Rfc8212PolicyStatus::Missing as i32,
            outbound_prefix_limits: vec![
                crate::proto::OutboundPrefixLimitState {
                    family: "ipv4_unicast".into(),
                    usage: 7,
                    limit: None,
                    headroom: None,
                    blocking: false,
                    reason: None,
                },
                crate::proto::OutboundPrefixLimitState {
                    family: "ipv6_unicast".into(),
                    usage: 50,
                    limit: Some(50),
                    headroom: Some(0),
                    blocking: true,
                    reason: Some("outbound_prefix_limit_reached".into()),
                },
            ],
            ..Default::default()
        }
    }

    fn rendered_detail(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|frame| draw(frame, app, &Theme::default()))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn assert_detail_row(rendered: &str, label: &str, expected: &str) {
        let line = rendered
            .lines()
            .find(|line| line.contains(label))
            .unwrap_or_else(|| panic!("missing detail row {label:?}\n{rendered}"));
        assert!(
            line.contains(expected),
            "detail row {label:?} did not contain {expected:?}: {line:?}"
        );
    }

    #[test]
    fn peer_detail_marks_stale_roster_until_recovery() {
        let mut app = App::new();
        app.on_data(snapshot(vec![safety_neighbor()], Freshness::Fresh));
        app.view = View::PeerDetail("192.0.2.2".into());
        app.on_data(snapshot(Vec::new(), Freshness::Stale));
        assert!(rendered_detail(&mut app, 80, 12).contains("stale | Peer Detail"));
        app.on_data(snapshot(vec![safety_neighbor()], Freshness::Fresh));
        let recovered = rendered_detail(&mut app, 80, 12);
        assert!(recovered.contains("Peer Detail"));
        assert!(!recovered.contains("stale | Peer Detail"));
    }

    #[test]
    fn peer_detail_distinguishes_unknown_outbound_usage_from_unlimited() {
        let mut neighbor = safety_neighbor();
        for limit in &mut neighbor.outbound_prefix_limits {
            limit.usage = u64::MAX;
            limit.headroom = None;
        }
        let mut app = App::new();
        app.on_data(snapshot(vec![neighbor.clone()], Freshness::Fresh));
        app.view = View::PeerDetail("192.0.2.2".into());
        let rendered = rendered_detail(&mut app, 130, 50);
        assert_detail_row(
            &rendered,
            "Outbound ipv4_unicast:",
            "usage=unknown limit=unlimited headroom=not applicable",
        );
        assert_detail_row(
            &rendered,
            "Outbound ipv6_unicast:",
            "usage=unknown limit=50 headroom=unknown",
        );
        assert!(!rendered.contains(&u64::MAX.to_string()));

        neighbor.outbound_prefix_limits[1].usage = 0;
        neighbor.outbound_prefix_limits[1].headroom = Some(50);
        app.on_data(snapshot(vec![neighbor], Freshness::Fresh));
        let rendered = rendered_detail(&mut app, 130, 50);
        assert_detail_row(
            &rendered,
            "Outbound ipv6_unicast:",
            "usage=0 limit=50 headroom=50",
        );
    }

    /// Mutation receipts: changing the production older-daemon negotiation
    /// label to plain `unknown`, rendering zero hold as `0s`, or rendering the
    /// empty family sentinel as `none` makes the old-daemon/default half red.
    #[test]
    fn peer_detail_pins_rich_safety_state_and_rolling_upgrade_unknowns() {
        let mut rich = App::new();
        rich.on_data(snapshot(vec![safety_neighbor()], Freshness::Fresh));
        rich.view = View::PeerDetail("192.0.2.2".into());
        let rendered = rendered_detail(&mut rich, 130, 50);
        assert!(rendered.contains("r Routes"));

        for (label, expected) in [
            ("Configured Hold Time:", "90s"),
            ("Local Address:", "127.0.0.1"),
            ("Negotiated Hold Time:", "30s"),
            ("Keepalive Interval:", "10s"),
            ("Configured Families:", "ipv4_unicast, ipv6_unicast"),
            ("Negotiated Families:", "ipv4_unicast"),
            ("Source:", "dynamic (192.0.2.0/24, group edge-clients)"),
            ("Peer Group:", "edge-clients"),
            ("Update Group:", "group:7"),
            ("RR Client:", "true"),
            ("Route Server Client:", "true"),
            (
                "Slow Peer:",
                "true (queue backlog signal; not a session-health verdict)",
            ),
            ("NEXT_HOP Ownership:", "strict_peer"),
            ("Interpret RFC 1997:", "true"),
            ("Accept OV State from eBGP:", "false"),
            ("RS Control Communities:", "false"),
            ("ORR Vantage:", "pop-a"),
            ("Import:", "present"),
            ("Export:", "missing"),
            (
                "Outbound ipv4_unicast:",
                "usage=7 limit=unlimited headroom=not applicable blocking=false",
            ),
            (
                "Outbound ipv6_unicast:",
                "usage=50 limit=50 headroom=0 blocking=true reason=outbound_prefix_limit_reached",
            ),
        ] {
            assert_detail_row(&rendered, label, expected);
        }
        assert!(rendered.contains("Effective Posture:"));
        assert!(rendered.contains("RFC 8212 Policy:"));
        assert!(rendered.contains("Outbound Prefix Limits:"));

        let mut missing_accept = safety_neighbor();
        missing_accept
            .effective_posture
            .as_mut()
            .unwrap()
            .accept_origin_validation_state = None;
        let mut older_posture = App::new();
        older_posture.on_data(snapshot(vec![missing_accept], Freshness::Fresh));
        older_posture.view = View::PeerDetail("192.0.2.2".into());
        let rendered = rendered_detail(&mut older_posture, 130, 50);
        assert_detail_row(&rendered, "Accept OV State from eBGP:", "unknown");

        let old_daemon = NeighborState {
            config: Some(NeighborConfig {
                address: "198.51.100.2".into(),
                remote_asn: 65003,
                hold_time: 0,
                families: Vec::new(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut old = App::new();
        old.on_data(snapshot(vec![old_daemon], Freshness::Fresh));
        old.view = View::PeerDetail("198.51.100.2".into());
        let rendered = rendered_detail(&mut old, 130, 50);
        assert_detail_row(&rendered, "Configured Hold Time:", "default (no override)");
        assert_detail_row(&rendered, "Configured Families:", "ipv4_unicast (default)");
        for label in [
            "Local Address:",
            "Negotiated Hold Time:",
            "Keepalive Interval:",
            "Negotiated Families:",
        ] {
            assert_detail_row(&rendered, label, "unknown (not exposed by daemon)");
        }
        assert_detail_row(
            &rendered,
            "Update Group:",
            "unknown (not exposed or no outbound registration)",
        );
        assert_detail_row(
            &rendered,
            "Outbound Prefix Limits:",
            "unknown (not exposed or no outbound registration)",
        );
        for label in [
            "NEXT_HOP Ownership:",
            "Interpret RFC 1997:",
            "Accept OV State from eBGP:",
            "RS Control Communities:",
            "ORR Vantage:",
        ] {
            assert_detail_row(&rendered, label, "unknown (not exposed by daemon)");
        }
        assert_detail_row(&rendered, "RR Client:", "false (not configured)");
        assert_detail_row(&rendered, "Route Server Client:", "false");
        assert_detail_row(
            &rendered,
            "Slow Peer:",
            "false (not flagged; not a session-health verdict)",
        );
        assert_detail_row(&rendered, "Import:", "unknown");
        assert_detail_row(&rendered, "Export:", "unknown");
    }

    #[test]
    fn peer_detail_retention_only_row_hides_default_configuration() {
        let mut app = App::new();
        app.on_data(snapshot(
            vec![NeighborState {
                config: Some(NeighborConfig {
                    address: "198.51.100.2".into(),
                    ..Default::default()
                }),
                retention_only: Some(true),
                ..Default::default()
            }],
            Freshness::Fresh,
        ));
        app.view = View::PeerDetail("198.51.100.2".into());
        let rendered = rendered_detail(&mut app, 130, 50);
        for label in [
            "Configured Hold Time:",
            "Configured Families:",
            "Peer Group:",
            "Route Server Client:",
            "Description:",
        ] {
            assert_detail_row(
                &rendered,
                label,
                "none (retention-only row: no configuration)",
            );
        }
    }

    /// A retention-only row comes from a current daemon: the absent session
    /// and posture are named as such, not as an older daemon's omission.
    #[test]
    fn peer_detail_names_a_retention_only_row() {
        let mut app = App::new();
        app.on_data(snapshot(
            vec![NeighborState {
                config: Some(NeighborConfig {
                    address: "198.51.100.2".into(),
                    remote_asn: 65003,
                    ..Default::default()
                }),
                retention_only: Some(true),
                ..Default::default()
            }],
            Freshness::Fresh,
        ));
        app.view = View::PeerDetail("198.51.100.2".into());
        let rendered = rendered_detail(&mut app, 130, 50);
        for label in [
            "Negotiation:",
            "Local Address:",
            "Negotiated Hold Time:",
            "Keepalive Interval:",
            "Negotiated Families:",
        ] {
            assert_detail_row(
                &rendered,
                label,
                "unavailable (retention-only row: no session)",
            );
        }
        for label in [
            "NEXT_HOP Ownership:",
            "Interpret RFC 1997:",
            "Accept OV State from eBGP:",
            "RS Control Communities:",
            "ORR Vantage:",
        ] {
            assert_detail_row(
                &rendered,
                label,
                "none (retention-only row: no configuration)",
            );
        }
        assert!(!rendered.contains("not exposed by daemon"));
    }

    /// Red proof: dropping either pending branch shows the desired count as
    /// if it had been delivered.
    #[test]
    fn pending_prefixes_tx_is_marked_in_table_and_detail() {
        let mut neighbor = safety_neighbor();
        neighbor.prefixes_sent = Some(4_200);
        neighbor.prefixes_sent_pending = Some(true);
        let mut app = App::new();
        app.on_data(snapshot(vec![neighbor.clone()], Freshness::Fresh));
        let table = rendered_detail(&mut app, 130, 8);
        assert!(table.contains(" ~4,200 "), "{table}");
        app.view = View::PeerDetail("192.0.2.2".into());
        let detail = rendered_detail(&mut app, 130, 50);
        assert_detail_row(&detail, "Prefixes Tx:", "4,200 (pending outbound resync)");

        neighbor.prefixes_sent_pending = Some(false);
        let mut app = App::new();
        app.on_data(snapshot(vec![neighbor], Freshness::Fresh));
        let table = rendered_detail(&mut app, 130, 8);
        assert!(
            !table.contains("~4,200") && table.contains(" 4,200 "),
            "{table}"
        );
        app.view = View::PeerDetail("192.0.2.2".into());
        let detail = rendered_detail(&mut app, 130, 50);
        assert!(!detail.contains("pending outbound resync"), "{detail}");
    }

    #[test]
    fn partial_rib_summary_shows_unknown_sent_count_as_question_mark() {
        let mut neighbor = safety_neighbor();
        neighbor.rib_status = crate::proto::NeighborRibStatus::Timeout as i32;
        neighbor.prefixes_sent = None;
        neighbor.prefixes_sent_pending = None;
        let mut app = App::new();
        app.on_data(snapshot(vec![neighbor.clone()], Freshness::Fresh));
        let table = rendered_detail(&mut app, 130, 8);
        let row = table
            .lines()
            .find(|line| line.contains("192.0.2.2"))
            .unwrap();
        assert!(row.split_whitespace().any(|cell| cell == "?"), "{row}");
        assert!(!row.split_whitespace().any(|cell| cell == "0"), "{row}");
        app.view = View::PeerDetail("192.0.2.2".into());
        let detail = rendered_detail(&mut app, 130, 50);
        let line = detail
            .lines()
            .find(|line| line.contains("Prefixes Tx:"))
            .unwrap();
        assert!(line.contains("?"), "{line}");
        assert!(!line.contains('0'), "{line}");
    }

    #[test]
    fn partial_rib_summary_empty_roster_does_not_claim_none_configured() {
        let mut data = snapshot(Vec::new(), Freshness::Fresh);
        data.neighbors_rib_status = "timeout";
        let rendered = rendered_snapshot(data);
        assert!(
            rendered.contains("retention-only neighbors may be missing"),
            "{rendered}"
        );
        assert!(!rendered.contains("no peers or dynamic ranges configured"));
    }

    /// A non-numeric remote ASN shows the session's AS beside the mode, as
    /// `rbgp neighbor <addr>` does.
    #[test]
    fn peer_detail_shows_the_session_asn_beside_a_non_numeric_mode() {
        let mut neighbor = safety_neighbor();
        let config = neighbor.config.as_mut().unwrap();
        config.remote_asn = 0;
        config.remote_asn_mode = crate::proto::RemoteAsnMode::External as i32;
        neighbor.negotiated_session = Some(crate::proto::NegotiatedSessionState {
            remote_asn: Some(65009),
            ..Default::default()
        });
        let mut app = App::new();
        app.on_data(snapshot(vec![neighbor], Freshness::Fresh));
        app.view = View::PeerDetail("192.0.2.2".into());
        let detail = rendered_detail(&mut app, 130, 50);
        // Mutation-red: the mode label alone renders `external`.
        assert_detail_row(&detail, "Remote ASN:", "external (session 65009)");
    }

    /// Mutation receipt: forcing the production paragraph scroll offset to zero
    /// makes the blocking-row assertion red. Counting a wrapped description as
    /// one row also makes it red, because the scroll then ends too early.
    #[test]
    fn peer_detail_130x8_wraps_and_reaches_final_blocking_row() {
        let mut neighbor = safety_neighbor();
        neighbor.config.as_mut().unwrap().description =
            format!("{}description-end", "long-description-".repeat(20));
        let final_row = "Outbound ipv6_unicast: usage=50 limit=50 headroom=0 blocking=true";
        let mut app = App::new();
        app.on_data(snapshot(vec![neighbor], Freshness::Fresh));
        app.view = View::PeerDetail("192.0.2.2".into());

        let initial = rendered_detail(&mut app, 130, 8);
        assert!(!initial.contains(final_row));
        assert_eq!(app.detail_page_height, 6);
        assert!(app.detail_max_scroll > app.detail_page_height);

        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::End,
            crossterm::event::KeyModifiers::NONE,
        ));
        let moved = rendered_detail(&mut app, 130, 8);
        assert!(moved.contains(final_row), "{moved}");
        assert!(rendered_detail(&mut app, 130, 70).contains("description-end"));
    }

    /// Red proof: removing the ninth header loses its rendered label.
    #[test]
    fn peer_table_labels_description_column() {
        assert!(rendered_peer_table(true, Freshness::Stale).contains("Description"));
    }

    /// Red proof: rendering the bare address removes row interface scope.
    #[test]
    fn peer_table_renders_scoped_neighbor_identity() {
        let rendered = rendered_peer_table(true, Freshness::Stale);
        assert!(rendered.contains("fe80::1%eth0"));
    }

    /// Red proof: removing the stale label makes retained data look fresh.
    #[test]
    fn header_labels_retained_neighbor_roster_as_stale() {
        let rendered = rendered_peer_table(true, Freshness::Stale);
        assert!(rendered.contains("stale: neighbors"));
    }

    /// Red proof: collapsing unavailable into stale mislabels a first failure.
    #[test]
    fn header_distinguishes_first_neighbor_failure_from_stale_data() {
        let rendered = rendered_peer_table(false, Freshness::Unavailable);
        assert!(rendered.contains("neighbors unavailable"));
        assert!(!rendered.contains("stale: neighbors"));
    }

    #[test]
    fn header_labels_global_unavailable_without_disconnect() {
        let mut data = snapshot(Vec::new(), Freshness::Unavailable);
        data.global = None;
        data.global_freshness = Freshness::Unavailable;

        let rendered = rendered_snapshot(data);

        assert!(rendered.contains("global unavailable"));
        assert!(rendered.contains("connected"));
    }

    #[test]
    fn header_labels_initial_rpki_failure_without_disconnect() {
        let mut data = snapshot(Vec::new(), Freshness::Unavailable);
        data.metrics_freshness = Freshness::Unavailable;

        let rendered = rendered_snapshot(data);

        assert!(rendered.contains("RPKI unavailable"));
        assert!(rendered.contains("connected"));
    }

    #[test]
    fn header_labels_retained_rpki_count_as_stale_without_disconnect() {
        let mut data = snapshot(Vec::new(), Freshness::Unavailable);
        data.rpki_vrp_count = Some(15);
        data.metrics_freshness = Freshness::Stale;

        let rendered = rendered_snapshot(data);

        assert!(rendered.contains("VRPs 15"));
        assert!(rendered.contains("stale: RPKI"));
        assert!(rendered.contains("connected"));
    }

    #[test]
    fn header_is_quiet_after_success_without_rpki_family() {
        let data = snapshot(Vec::new(), Freshness::Unavailable);
        let rendered = rendered_snapshot(data);

        assert!(!rendered.contains("RPKI unavailable"));
        assert!(!rendered.contains("stale: RPKI"));
        assert!(!rendered.contains("VRPs"));
        assert!(rendered.contains("connected"));

        let mut data = snapshot(Vec::new(), Freshness::Unavailable);
        data.metrics_freshness = Freshness::Stale;
        let rendered = rendered_snapshot(data);
        assert!(!rendered.contains("RPKI"));
        assert!(!rendered.contains("VRPs"));
    }

    #[test]
    fn empty_roster_renders_fresh_dynamic_range_count_and_proven_zero() {
        let mut configured = snapshot(Vec::new(), Freshness::Fresh);
        configured.dynamic_range_count = Some(2);
        assert!(
            rendered_snapshot(configured).contains("0 active peers; 2 dynamic ranges configured")
        );

        let unconfigured = rendered_snapshot(snapshot(Vec::new(), Freshness::Fresh));
        assert!(unconfigured.contains("0 active peers; no peers or dynamic ranges configured"));
    }

    #[test]
    fn initial_dynamic_range_failure_is_unavailable_but_connected() {
        let mut data = snapshot(Vec::new(), Freshness::Fresh);
        data.dynamic_range_count = None;
        data.dynamic_ranges_freshness = Freshness::Unavailable;

        let rendered = rendered_snapshot(data);

        assert!(rendered.contains("0 active peers; dynamic ranges unavailable"));
        assert!(rendered.contains("connected"));
        assert!(!rendered.contains("disconnected"));
    }

    #[test]
    fn stale_dynamic_range_count_retains_nonzero_and_zero_without_false_proof() {
        for (count, expected) in [
            (
                2,
                "0 active peers; last known dynamic range count: 2 (stale)",
            ),
            (
                0,
                "0 active peers; last known dynamic range count: 0 (stale)",
            ),
        ] {
            let mut data = snapshot(Vec::new(), Freshness::Fresh);
            data.dynamic_range_count = Some(count);
            data.dynamic_ranges_freshness = Freshness::Stale;
            let rendered = rendered_snapshot(data);
            assert!(rendered.contains(expected));
            if count == 0 {
                assert!(!rendered.contains("no peers or dynamic ranges configured"));
            }
        }
    }

    fn rendered_app(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|frame| draw(frame, app, &Theme::default()))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn best_rib_test_backend_renders_all_states_and_columns_without_tiny_panic() {
        let mut app = App::new();
        app.view = View::RouteExplorer("198.51.100.1".into());
        app.rib_page = Some(RibPageState::Loading);
        assert!(rendered_app(&mut app, 100, 8).contains("Loading routes"));
        app.rib_page = Some(RibPageState::Error("RIB unavailable: down".into()));
        assert!(rendered_app(&mut app, 100, 8).contains("RIB unavailable: down"));
        app.rib_page = Some(RibPageState::Ready(crate::proto::ListRoutesResponse {
            total_count: 0,
            ..Default::default()
        }));
        assert!(rendered_app(&mut app, 100, 8).contains("No best routes"));
        app.rib_page = Some(RibPageState::Ready(crate::proto::ListRoutesResponse {
            routes: vec![crate::proto::Route {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                next_hop: "192.0.2.1".into(),
                peer_address: "192.0.2.2".into(),
                as_path: vec![64512, 64496],
                path_id: u32::MAX,
                local_pref: 100,
                med_attr: Some(0),
                validation_state: "valid".into(),
                aspa_state: "unknown".into(),
                ..Default::default()
            }],
            total_count: 1,
            ..Default::default()
        }));
        app.rib_table_state.select(Some(0));
        let rendered = rendered_app(&mut app, 150, 8);
        for text in [
            "Routes: Best",
            "global | explain target 198.51.100.1",
            "IPv4 unicast",
            "no filter",
            "203.0.113.0/24",
            "192.0.2.1",
            "64512 64496",
            "PathID",
            "4294967295",
            "LocalPref",
            "MED",
            "RPKI",
            "ASPA",
            "Enter Explain",
        ] {
            assert!(rendered.contains(text), "missing {text}");
        }
        let _ = rendered_app(&mut app, 1, 1);
    }

    #[test]
    fn route_explorer_renders_every_view_status_rejected_rows_and_editor() {
        use crate::tui::app::RIB_RESTART_NOTICE;
        use crate::tui::data::{PrefixFilter, RibView};

        let mut app = App::new();
        app.view = View::RouteExplorer("198.51.100.1".into());
        for (view, expected) in [
            (RibView::Best, "No best routes"),
            (RibView::Received, "No received routes"),
            (RibView::Advertised, "No advertised routes"),
        ] {
            app.rib_view = view;
            app.rib_page = Some(RibPageState::Ready(crate::proto::ListRoutesResponse {
                total_count: 0,
                ..Default::default()
            }));
            let rendered = rendered_app(&mut app, 120, 10);
            assert!(rendered.contains(expected), "missing {expected}");
            assert!(rendered.contains(&format!("Routes: {}", view.label())));
        }
        app.rib_view = RibView::Best;
        assert!(rendered_app(&mut app, 120, 10).contains("Enter Explain"));
        app.rib_view = RibView::Received;
        let rendered = rendered_app(&mut app, 120, 10);
        assert!(rendered.contains("peer 198.51.100.1"));
        assert!(rendered.contains("Enter n/a"));

        app.rib_view = RibView::Best;
        app.rib_family = RibFamily::Ipv6Unicast;
        app.rib_filter = Some(PrefixFilter {
            addr: "2001:db8::".parse().unwrap(),
            len: 32,
            longer: true,
        });
        app.rib_notice = Some(RIB_RESTART_NOTICE);
        app.rib_previous_tokens = vec![String::new(), "a".into()];
        app.rib_page = Some(RibPageState::Ready(crate::proto::ListRoutesResponse {
            routes: vec![crate::proto::Route {
                prefix: "2001:db8:1::".into(),
                prefix_length: 48,
                ..Default::default()
            }],
            total_count: 42,
            page_version: Some(crate::proto::RoutePageVersion {
                epoch: 7,
                generation: 77,
            }),
            ..Default::default()
        }));
        app.rib_table_state.select(Some(0));
        let rendered = rendered_app(&mut app, 170, 10);
        for text in [
            "IPv6 unicast",
            "filter 2001:db8::/32 +longer",
            "row 1/1",
            "server page 3",
            "table now 42",
            "version 7.77",
            RIB_RESTART_NOTICE,
            "Space/PgDn screen",
            "n/p server page",
            "Enter Explain",
        ] {
            assert!(rendered.contains(text), "missing {text}");
        }
        // 10 rows - 2 borders - status - keys - header = 5 data rows.
        assert_eq!(app.rib_page_height, 5);
        app.rib_page = Some(RibPageState::Ready(crate::proto::ListRoutesResponse {
            total_count: 0,
            ..Default::default()
        }));
        assert!(
            rendered_app(&mut app, 120, 10).contains("No best routes match 2001:db8::/32 +longer")
        );

        app.rib_view = RibView::Rejected;
        let rejected =
            |routes: Vec<crate::proto::RejectedRoute>, retained: usize| RibPageState::Rejected {
                page: crate::proto::ListRejectedRoutesResponse {
                    peer_interface: Default::default(),
                    peer_address: "198.51.100.1".into(),
                    retention_enabled: true,
                    capacity: 1024,
                    routes,
                    evictions_since_reset: Some(2),
                    ..Default::default()
                },
                retained,
            };
        app.rib_page = Some(rejected(
            vec![crate::proto::RejectedRoute {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                path_id: u32::MAX,
                reason: "policy_reject".into(),
                reason_detail: "deny-bogons:term1".into(),
                next_hop: "192.0.2.1".into(),
                as_path: "64512 64496".into(),
                rpki_validation: "invalid".into(),
                ..Default::default()
            }],
            5,
        ));
        app.rib_table_state.select(Some(0));
        let rendered = rendered_app(&mut app, 180, 10);
        for text in [
            "Routes: Rejected",
            "PathID",
            "4294967295",
            "203.0.113.0/24",
            "policy_reject",
            "deny-bogons:term1",
            "invalid",
            "page 1 of 1",
            "matched 1 of 5 retained (cap 1024)",
            "evictions 2",
            "Enter n/a",
        ] {
            assert!(rendered.contains(text), "missing {text}");
        }
        app.rib_page = Some(rejected(Vec::new(), 3));
        assert!(rendered_app(&mut app, 120, 10).contains("No retained rejected routes match"));
        app.rib_page = Some(rejected(Vec::new(), 0));
        assert!(rendered_app(&mut app, 120, 10).contains("No retained rejected routes"));
        if let Some(RibPageState::Rejected { page, .. }) = app.rib_page.as_mut() {
            page.retention_enabled = false;
            page.evictions_since_reset = None;
        }
        let rendered = rendered_app(&mut app, 120, 10);
        assert!(rendered.contains("retention is disabled"));
        assert!(rendered.contains("evictions unknown"));

        app.rib_editor = Some(PrefixEditor {
            mode: EditorMode::Filter,
            input: "2001:db8::/3".into(),
            cursor: 12,
            longer: true,
            error: None,
        });
        let rendered = rendered_app(&mut app, 120, 12);
        for text in [
            "Prefix filter",
            "2001:db8::/3",
            "[x] longer prefixes (Tab)",
            "exact IPv6 unicast prefix",
            "Enter apply (empty clears)",
        ] {
            assert!(rendered.contains(text), "missing {text}");
        }
        app.rib_editor = Some(PrefixEditor {
            mode: EditorMode::Explain,
            input: String::new(),
            cursor: 0,
            longer: false,
            error: Some("enter a prefix".into()),
        });
        let rendered = rendered_app(&mut app, 120, 12);
        assert!(rendered.contains("Explain prefix to 198.51.100.1"));
        assert!(rendered.contains("enter a prefix"));
        assert!(rendered.contains("Enter explain"));
        app.rib_page = Some(RibPageState::Loading);
        assert!(rendered_app(&mut app, 120, 12).contains("Page loading; press Enter"));
        app.rib_page = Some(RibPageState::Error("failed".into()));
        assert!(rendered_app(&mut app, 120, 12).contains("Enter explain"));
        let _ = rendered_app(&mut app, 1, 1);
    }

    #[test]
    fn explain_test_backend_renders_verdict_reasons_gates_and_modifications() {
        let mut app = App::new();
        app.view = View::AdvertisedExplain("198.51.100.1".into());
        app.explain = Some(ExplainState::Ready(Box::new(
            crate::proto::ExplainAdvertisedRouteResponse {
                peer_interface: Default::default(),
                route_peer_interface: Default::default(),
                decision: ExplainDecision::Deny as i32,
                peer_address: "198.51.100.1".into(),
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                next_hop: "192.0.2.1".into(),
                route_peer_address: "192.0.2.2".into(),
                route_type: "external".into(),
                path_id: 42,
                add_path_send_max: 0,
                prefix_admission: None,
                rd: "65000:100".into(),
                source: Some(crate::proto::RouteSourceIdentity {
                    peer_interface: Default::default(),
                    peer_address: "192.0.2.9".into(),
                    path_id: 7,
                }),
                orr_vantage: "10.0.1.1".into(),
                orr_candidates: vec![
                    crate::proto::OrrExplainCandidate {
                        peer_address: "192.0.2.2".into(),
                        next_hop: "192.0.2.1".into(),
                        cost: Some(10),
                        selected: true,
                        ..Default::default()
                    },
                    crate::proto::OrrExplainCandidate {
                        peer_address: "192.0.2.3".into(),
                        next_hop: "192.0.2.254".into(),
                        cost: None,
                        selected: false,
                        ..Default::default()
                    },
                ],
                update_group_id: Some(7),
                already_advertised: true,
                deny_validation: vec![],
                statements: vec![],
                reasons: vec![crate::proto::ExplainReason {
                    code: "policy_denied".into(),
                    message: "term reject-bogon".into(),
                }],
                gates: vec![crate::proto::ExportGateStep {
                    gate: "export_policy".into(),
                    code: "policy_denied".into(),
                    verdict: ExportGateVerdict::Stop as i32,
                    detail: "term reject-bogon".into(),
                }],
                modifications: Some(crate::proto::ExplainModifications {
                    set_local_pref: Some(200),
                    set_med: Some(0),
                    set_next_hop: "192.0.2.9".into(),
                    communities_add: vec![4_259_840_001],
                    extended_communities_add: vec![4_294_967_297, 4_294_967_298],
                    extended_communities_remove: vec![8_589_934_593],
                    large_communities_add: vec!["64512:1:2".into()],
                    as_path_prepend: vec![64512; 2],
                    ..Default::default()
                }),
            },
        )));
        let rendered = rendered_app(&mut app, 160, 40);
        for text in [
            "Decision: Deny",
            "RD: 65000:100",
            "Source path: 192.0.2.9 inbound path ID 7",
            "Route peer: 192.0.2.2",
            "Route type: external",
            "Outbound path ID: 42",
            "Update group: 7",
            "ORR vantage: 10.0.1.1",
            "ORR candidates (per-vantage best first)",
            "192.0.2.2 next-hop 192.0.2.1 cost=10 (selected)",
            "192.0.2.3 next-hop 192.0.2.254 cost=unreachable",
            "already advertised",
            "Reasons",
            "policy_denied",
            "Export gates",
            "export_policy",
            "stop",
            "Modifications",
            "local-pref=200",
            "MED=0",
            "prepend=64512 64512",
            "communities+=65000:1",
            "extended-communities+=0x0000000100000001,0x0000000100000002",
            "extended-communities-=0x0000000200000001",
        ] {
            assert!(rendered.contains(text), "missing {text}");
        }
        assert!(!rendered.contains("4259840001"));
        assert!(!rendered.contains("[4294967297"));
        app.explain = Some(ExplainState::Ready(Box::new(
            crate::proto::ExplainAdvertisedRouteResponse {
                decision: ExplainDecision::Advertise as i32,
                ..Default::default()
            },
        )));
        assert!(rendered_app(&mut app, 40, 4).contains("Decision: Advertise"));
        let _ = rendered_app(&mut app, 1, 1);
    }

    fn plain_neighbor(address: &str, remote_asn: u32) -> NeighborState {
        NeighborState {
            config: Some(NeighborConfig {
                address: address.into(),
                remote_asn,
                ..Default::default()
            }),
            state: crate::proto::SessionState::Established as i32,
            uptime_seconds: 3723,
            prefixes_received: 1_050_000,
            prefixes_sent: Some(1_050_000),
            ..Default::default()
        }
    }

    #[test]
    fn tables_leave_out_columns_instead_of_cutting_numbers() {
        let mut data = snapshot(
            vec![plain_neighbor("192.0.2.10", 4_200_000_010)],
            Freshness::Fresh,
        );
        data.health.as_mut().unwrap().total_routes = 1_050_000;
        data.rpki_vrp_count = Some(612_345);
        let mut app = App::new();
        app.on_data(data);
        let wide = ["AS 65001", "01:02:03", "1,050,000 1,050,000", "4200000010"];
        for (width, texts) in [
            (200, &["VRPs 612,345", "rid 10.0.0.1", "Description"][..]),
            (80, &["VRPs 612,345", "Established"]),
        ] {
            let rendered = rendered_detail(&mut app, width, 10);
            for text in wide.iter().chain(texts) {
                assert!(rendered.contains(text), "missing {text}\n{rendered}");
            }
        }
        let narrow = rendered_detail(&mut app, 40, 10);
        for text in ["routes 1,050,000 ", "192.0.2.10 ", " Established"] {
            assert!(narrow.contains(text), "missing {text}\n{narrow}");
        }
        assert!(!narrow.contains("420"), "{narrow}");

        app.view = View::RouteExplorer("192.0.2.10".into());
        app.rib_page = Some(RibPageState::Ready(crate::proto::ListRoutesResponse {
            routes: vec![crate::proto::Route {
                prefix: "2001:db8:1234:5678::".into(),
                prefix_length: 64,
                next_hop: "2001:db8:ffff::10".into(),
                as_path: vec![64512, 64496, 65000],
                med_attr: Some(4_000_000_000),
                ..Default::default()
            }],
            total_count: 1,
            ..Default::default()
        }));
        for (width, texts) in [
            (200, &["4000000000", "| Esc Back"][..]),
            (80, &["Esc Back"]),
        ] {
            let rendered = rendered_detail(&mut app, width, 24);
            for text in [
                "2001:db8:1234:5678::/64",
                "2001:db8:ffff::10",
                "64512 64496 65000",
            ]
            .iter()
            .chain(texts)
            {
                assert!(rendered.contains(text), "missing {text}\n{rendered}");
            }
        }
        assert!(!rendered_detail(&mut app, 80, 24).contains("400000"));
    }

    /// Rows off the screen are drawn without text; none of them may be visible
    /// after the selection jumps.
    #[test]
    fn long_peer_table_draws_every_visible_row() {
        let mut app = App::new();
        app.on_data(snapshot(
            (0..500)
                .map(|n| plain_neighbor(&format!("10.0.{}.{}", n / 250, n % 250), 65000))
                .collect(),
            Freshness::Fresh,
        ));
        for selected in [0, 499, 480, 250, 251, 20, 499, 0] {
            app.peer_table_state.select(Some(selected));
            let rendered = rendered_detail(&mut app, 80, 24);
            // 24 rows - 3 header - table header - footer.
            assert_eq!(rendered.matches("Established").count(), 19, "{rendered}");
        }
    }

    #[test]
    fn narrow_help_and_peer_footer_keep_the_last_words() {
        let mut app = App::new();
        let table = rendered_detail(&mut app, 60, 24);
        assert!(table.contains("Enter Detail"), "{table}");
        assert!(table.contains("Last poll:"), "{table}");
        app.show_help = true;
        let help = rendered_detail(&mut app, 60, 24);
        for text in ["explorer)", "IPv4/IPv6", "Press any key to close"] {
            assert!(help.contains(text), "missing {text}\n{help}");
        }
    }

    #[test]
    fn short_terminal_help_scrolls_to_last_shortcut_keeping_controls() {
        let mut app = App::new();
        app.show_help = true;
        let first = rendered_detail(&mut app, 60, 21);
        assert!(
            app.help_max_scroll > 0,
            "help must scroll on a 60x21 terminal"
        );
        assert!(first.contains("scroll; Esc closes"), "{first}");
        assert!(!first.contains("Back one view / cancel editor"), "{first}");

        // A scroll key moves the overlay instead of dismissing it.
        let before = app.help_scroll;
        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Down,
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(app.show_help);
        assert_eq!(app.help_scroll, before + 1);

        while app.help_scroll < app.help_max_scroll {
            app.on_key(crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::PageDown,
                crossterm::event::KeyModifiers::NONE,
            ));
            assert!(app.show_help);
        }
        let last = rendered_detail(&mut app, 60, 21);
        assert!(last.contains("Back one view / cancel editor"), "{last}");
        assert!(
            last.contains("scroll; Esc closes"),
            "controls stay visible: {last}"
        );

        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Esc,
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(!app.show_help);
    }

    #[test]
    fn peer_table_keeps_large_rates_and_flap_counts_whole() {
        let mut peer = plain_neighbor("192.0.2.10", 65001);
        peer.flap_count = 123_456;
        let mut app = App::new();
        app.on_data(snapshot(vec![peer], Freshness::Fresh));
        app.peer_rates.insert(
            "192.0.2.10".into(),
            crate::tui::app::PeerRates {
                updates_per_sec_rx: 99_999.0,
                updates_per_sec_tx: 1.0,
            },
        );
        let table = rendered_detail(&mut app, 160, 24);
        assert!(table.contains("100000.0 123456"), "{table}");
    }

    #[test]
    fn help_and_explain_are_whole_at_80_columns() {
        let mut app = App::new();
        app.show_help = true;
        let help = rendered_detail(&mut app, 80, 24);
        for text in ["typed prefix (route explorer)", "Press any key to close"] {
            assert!(help.contains(text), "missing {text}\n{help}");
        }
        app.show_help = false;
        app.view = View::AdvertisedExplain("198.51.100.1".into());
        app.explain = Some(ExplainState::Ready(Box::new(
            crate::proto::ExplainAdvertisedRouteResponse {
                gates: vec![crate::proto::ExportGateStep {
                    detail: format!("{}detail-end", "long detail ".repeat(20)),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )));
        assert!(rendered_detail(&mut app, 80, 24).contains("detail-end"));
        assert!(!rendered_detail(&mut app, 80, 6).contains("Esc Back"));
        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::End,
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(rendered_detail(&mut app, 80, 6).contains("Esc Back"));
    }
}
