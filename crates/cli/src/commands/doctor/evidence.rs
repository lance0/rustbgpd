//! Bounded evidence for an offline reader. Samples do not change check severity.

use std::collections::BTreeMap;

use rustbgpd_policy::rpol::DiagnosticCode;
use serde::Serialize;

use super::{Connection, neighbor_identity, rib_status_incomplete};
use crate::proto::{NeighborState, SighupReloadRecord};

#[derive(Serialize)]
pub(super) struct Reload {
    started_unix_millis: u64,
    finished_unix_millis: u64,
    applied_total: u64,
    unapplied_total: u64,
    first_rpol_diagnostic: Option<PolicyLocation>,
}

#[derive(Serialize)]
struct PolicyLocation {
    code: &'static str,
    line: u32,
    column: u32,
}

impl From<&SighupReloadRecord> for Reload {
    fn from(record: &SighupReloadRecord) -> Self {
        Self {
            started_unix_millis: record.started_unix_millis,
            finished_unix_millis: record.finished_unix_millis,
            applied_total: record.applied_total,
            unapplied_total: record.unapplied_total,
            first_rpol_diagnostic: (record.failure_bucket == "parse.preflight")
                .then(|| record.failure_detail.lines().find_map(policy_location))
                .flatten(),
        }
    }
}

// The human receipt includes candidate paths, keys and free text. Keep only
// coordinates and a known compiler code from `path.rpol:line:column: code`.
fn policy_location(text: &str) -> Option<PolicyLocation> {
    let (location, code) = text.rsplit_once(": ")?;
    let code = [
        DiagnosticCode::Compile,
        DiagnosticCode::Lex,
        DiagnosticCode::Parse,
        DiagnosticCode::Resolve,
        DiagnosticCode::Typecheck,
        DiagnosticCode::Lower,
    ]
    .into_iter()
    .map(DiagnosticCode::label)
    .find(|&label| label == code)?;
    let (path, column) = location.rsplit_once(':')?;
    let (path, line) = path.rsplit_once(':')?;
    path.strip_suffix(".rpol")?;
    Some(PolicyLocation {
        code,
        line: line.parse().ok()?,
        column: column.parse().ok()?,
    })
}

#[derive(Serialize)]
pub(super) struct Waiters<'a> {
    sample: Vec<Waiter<'a>>,
    truncated: bool,
}

#[derive(Serialize)]
struct Waiter<'a> {
    peer: String,
    afi: u32,
    safi: u32,
    waiter_state: &'a str,
    remaining_millis: u64,
}

// A released roster preserves the last waiter state. Only active gates with
// an outstanding dependency explain a current wait.
pub(super) fn waiters(neighbors: &[NeighborState]) -> Option<Waiters<'_>> {
    let mut sample = Vec::new();
    for n in neighbors {
        // The rows come from the RIB: a stale session read does not affect them.
        if n.selection_deferral.is_empty() || rib_status_incomplete(n.rib_status_label()) {
            continue;
        }
        let Some(config) = &n.config else { continue };
        for row in &n.selection_deferral {
            if !row.active
                || !matches!(
                    row.waiter_state.as_str(),
                    "awaiting_session" | "awaiting_eor" | "awaiting_refresh"
                )
            {
                continue;
            }
            if sample.len() == 32 {
                return Some(Waiters {
                    sample,
                    truncated: true,
                });
            }
            sample.push(Waiter {
                peer: neighbor_identity(config, &n.learned_peer_address),
                afi: row.afi,
                safi: row.safi,
                waiter_state: &row.waiter_state,
                remaining_millis: row.remaining_millis,
            });
        }
    }
    (!sample.is_empty()).then_some(Waiters {
        sample,
        truncated: false,
    })
}

#[derive(Serialize)]
pub(super) struct LocalSnapshot {
    pid: u32,
    network_namespace_tcp_ext: BTreeMap<&'static str, u64>,
}

pub(super) fn local_snapshot(connection: &Connection) -> Option<LocalSnapshot> {
    let process = connection.local_process()?;
    let netstat = process.read_file("net/netstat")?;
    if connection.local_process() != Some(process) {
        return None;
    }
    let drops = tcp_drops(&netstat);
    (!drops.is_empty()).then_some(LocalSnapshot {
        pid: process.pid,
        network_namespace_tcp_ext: drops,
    })
}

// TcpExt is a header/value pair. Column order and availability vary by kernel.
fn tcp_drops(netstat: &str) -> BTreeMap<&'static str, u64> {
    const FIELDS: [&str; 4] = [
        "TCPMD5NotFound",
        "TCPMD5Unexpected",
        "TCPMD5Failure",
        "TCPMinTTLDrop",
    ];
    let mut lines = netstat.lines();
    let mut drops = BTreeMap::new();
    let Some(header) = lines.find_map(|line| line.strip_prefix("TcpExt:")) else {
        return drops;
    };
    let Some(values) = lines.next().and_then(|line| line.strip_prefix("TcpExt:")) else {
        return drops;
    };
    let mut values = values.split_ascii_whitespace();
    for name in header.split_ascii_whitespace() {
        let Some(value) = values.next() else {
            return BTreeMap::new();
        };
        if let Some(key) = FIELDS.into_iter().find(|&field| field == name)
            && let Ok(count) = value.parse()
        {
            drops.insert(key, count);
        }
    }
    if values.next().is_some() {
        drops.clear();
    }
    drops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_waiters_exclude_released_and_satisfied_rows_before_capping() {
        let row = crate::proto::SelectionDeferralFamilyState {
            active: true,
            waiter_state: "awaiting_eor".into(),
            afi: 1,
            safi: 1,
            ..Default::default()
        };
        let mut peer = NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: "192.0.2.3".into(),
                ..Default::default()
            }),
            selection_deferral: vec![
                crate::proto::SelectionDeferralFamilyState {
                    active: false,
                    ..row.clone()
                },
                crate::proto::SelectionDeferralFamilyState {
                    waiter_state: "satisfied".into(),
                    ..row.clone()
                },
            ],
            ..Default::default()
        };
        assert!(waiters(std::slice::from_ref(&peer)).is_none());
        peer.selection_deferral.push(row);
        let peers = vec![peer; 33];
        let full = waiters(&peers[..32]).unwrap();
        assert!(!full.truncated);
        assert_eq!(full.sample[0].peer, "192.0.2.3");
        assert_eq!(full.sample[0].waiter_state, "awaiting_eor");
        let capped = waiters(&peers).unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.sample.len(), 32);
    }

    #[test]
    fn a_waiter_with_a_stale_session_read_stays_in_the_sample() {
        use crate::proto::NeighborRibStatus;

        let mut peer = NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: "192.0.2.3".into(),
                ..Default::default()
            }),
            stale: true,
            rib_status: NeighborRibStatus::Available.into(),
            selection_deferral: vec![crate::proto::SelectionDeferralFamilyState {
                active: true,
                waiter_state: "awaiting_eor".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let found = waiters(std::slice::from_ref(&peer)).expect("the only waiter is reported");
        assert_eq!(found.sample[0].peer, "192.0.2.3");
        for missing in [NeighborRibStatus::Timeout, NeighborRibStatus::Unavailable] {
            peer.rib_status = missing.into();
            assert!(waiters(std::slice::from_ref(&peer)).is_none());
        }
    }

    #[test]
    fn tcp_drops_follow_column_names_and_never_invent_zero() {
        let text = "IpExt: Other\nIpExt: 5\nTcpExt: TCPMinTTLDrop Other TCPMD5Failure TCPMD5Unexpected\nTcpExt: 4 910 3 0\n";
        assert_eq!(
            tcp_drops(text),
            BTreeMap::from([
                ("TCPMinTTLDrop", 4),
                ("TCPMD5Failure", 3),
                ("TCPMD5Unexpected", 0)
            ])
        );
        for bad in [
            "TcpExt: TCPMD5Failure Other\nTcpExt: 3",
            "TcpExt: TCPMD5Failure\nIpExt: 3",
            "TcpExt: TCPMD5Failure\nTcpExt: 3 4",
            "TcpExt: TCPMD5Failure\nTcpExt: -1",
        ] {
            assert!(tcp_drops(bad).is_empty());
        }
    }

    #[test]
    fn unknown_or_incomplete_diagnostics_do_not_leave_the_host() {
        for bad in [
            "private.rpol:6:16: unknown",
            "private.rpol:6:16: parse-error private",
            "private.rpol:6: parse-error",
            "private.toml:6:16: parse-error",
        ] {
            assert!(policy_location(bad).is_none());
        }
    }
}
