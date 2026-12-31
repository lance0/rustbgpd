//! A counter can prove an event, not an ongoing outage. Keep historical
//! counts informational unless a separate observation establishes current impact.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::proto::injection_service_client::InjectionServiceClient;
use crate::proto::{InjectionLeaseEntry, ListInjectionLeasesRequest};

use super::{Check, CheckStatus, Connection, parse_metric_labels, redact_text, rpc_with_timeout};

#[derive(Default)]
struct Events {
    dropped: u64,
    refusals: BTreeMap<String, u64>,
    expiries: BTreeMap<String, u64>,
    malformed: BTreeMap<(String, String), u64>,
}

impl Events {
    fn read(metrics: &str) -> Self {
        let mut events = Self::default();
        for line in metrics.lines() {
            if let Some(value) = line.strip_prefix("bgp_log_lines_dropped_total ") {
                events.dropped = value.parse().unwrap_or_default();
                continue;
            }
            let Some((family, rest)) = line.split_once('{') else {
                continue;
            };
            let key = match family {
                "bgp_grpc_authz_decisions_total" => "result",
                "bgp_grpc_tls_handshake_failures_total" => "reason",
                "bgp_injection_lease_expiries_total" => "owner",
                "bgp_update_malformed_total" => "disposition",
                _ => continue,
            };
            let Some((labels, value)) = rest.rsplit_once("} ") else {
                continue;
            };
            let Ok(count @ 1..) = value.parse::<u64>() else {
                continue;
            };
            let Some(mut labels) = parse_metric_labels(labels) else {
                continue;
            };
            let Some(label) = labels.remove(key) else {
                continue;
            };
            match key {
                "owner" => {
                    events.expiries.insert(label, count);
                }
                "disposition" => {
                    if let Some(peer) = labels.remove("peer") {
                        events.malformed.insert((peer, label), count);
                    }
                }
                "result"
                    if !matches!(
                        label.as_str(),
                        "authn_failed"
                            | "principal_unmapped"
                            | "listener_tier_denied"
                            | "role_tier_denied"
                    ) && !(matches!(
                        labels.get("tier").map(String::as_str),
                        Some("mutating" | "operator_only")
                    ) && matches!(
                        label.as_str(),
                        "handler_invalid_argument"
                            | "handler_permission_denied"
                            | "handler_failed_precondition"
                            | "handler_resource_exhausted"
                    )) => {}
                _ => {
                    let kind = if key == "reason" { "tls" } else { "rpc" };
                    let total = events
                        .refusals
                        .entry(format!("{kind}.{label}"))
                        .or_default();
                    *total = total.saturating_add(count);
                }
            }
        }
        events
    }

    fn checks(self, leases: Option<&[InjectionLeaseEntry]>) -> Vec<Check> {
        let mut checks = Vec::new();
        if self.dropped > 0 {
            checks.push(Check {
                name: "daemon.log_loss".into(),
                status: CheckStatus::Ok,
                detail: format!("history: {} log lines lost since startup; check the log mount and reader, then watch for growth with `rbgp metrics | grep '^bgp_log_lines_dropped_total '`", self.dropped),
            });
        }
        for (reason, count) in self.refusals {
            let (kind, metric) = if reason.starts_with("tls.") {
                ("TLS handshake", "bgp_grpc_tls_handshake_failures_total")
            } else {
                ("RPC", "bgp_grpc_authz_decisions_total")
            };
            let plural = if count == 1 { "" } else { "s" };
            checks.push(Check {
                name: format!("daemon.grpc.{reason}"),
                status: CheckStatus::Ok,
                detail: format!("history: {count} failed {kind}{plural} since startup ({reason}); compare the caller's errors with `rbgp metrics | grep '^{metric}{{'`"),
            });
        }
        for ((peer, disposition), count) in self.malformed {
            checks.push(Check {
                name: format!("peer.{peer}.malformed.{disposition}"),
                status: CheckStatus::Ok,
                detail: format!("history: malformed UPDATEs from {peer} ({disposition}): {count}; inspect the attribute and reason with `rbgp metrics | grep '^bgp_update_malformed_causes_total{{'`"),
            });
        }
        for (owner, count) in self.expiries {
            let listed_owner = if owner == "literal:_other" {
                "_other"
            } else {
                &owner
            };
            let state = match leases {
                _ if owner == "_other" => "aggregated owners, current generations unknown",
                None => "current generation unknown",
                Some(rows)
                    if rows
                        .iter()
                        .any(|row| row.owner == listed_owner && row.lease_remaining_ms > 0) =>
                {
                    continue;
                }
                Some(_) => "no live replacement listed",
            };
            // An expired generation may have been empty or deliberately retired.
            let owner = redact_text(&owner);
            checks.push(Check {
                name: format!("injection.lease_expired.{owner}"),
                status: CheckStatus::Ok,
                detail: format!("history: lease expiries for {owner} since startup: {count} ({state}); compare controller intent with `rbgp metrics | grep '^bgp_injection_lease'`"),
            });
        }
        checks
    }
}

pub(super) async fn checks(
    connection: &Connection,
    metrics: &str,
    read_budget: Duration,
) -> Vec<Check> {
    let events = Events::read(metrics);
    let leases = if events.expiries.keys().any(|owner| owner != "_other") {
        let mut client = InjectionServiceClient::with_interceptor(
            connection.channel(),
            connection.interceptor(),
        );
        rpc_with_timeout(
            "ListInjectionLeases",
            read_budget,
            client.list_injection_leases(ListInjectionLeasesRequest::default()),
        )
        .await
        .ok()
        .map(|response| response.into_inner().leases)
    } else {
        None
    };
    events.checks(leases.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_are_history_not_a_claim_that_the_fault_persists() {
        let events = Events::read(
            "bgp_log_lines_dropped_total 28\n\
            bgp_grpc_tls_handshake_failures_total{reason=\"certificate_expired\"} 1\n\
            bgp_grpc_authz_decisions_total{result=\"principal_unmapped\",tier=\"sensitive_read\"} 1\n\
            bgp_grpc_authz_decisions_total{authn=\"mtls\",result=\"handler_failed_precondition\",tier=\"operator_only\"} 79\n\
            bgp_grpc_authz_decisions_total{authn=\"uds_owner\",tier=\"mutating\",result=\"handler_failed_precondition\"} 1\n\
            bgp_update_malformed_total{peer=\"192.0.2.1\",disposition=\"treat_as_withdraw\"} 3",
        );
        let checks = events.checks(None);
        for (name, fragment) in [
            ("daemon.log_loss", "28 log lines lost"),
            ("daemon.grpc.tls.certificate_expired", "1 failed TLS"),
            ("daemon.grpc.rpc.principal_unmapped", "1 failed RPC"),
            (
                "daemon.grpc.rpc.handler_failed_precondition",
                "80 failed RPCs",
            ),
            (
                "peer.192.0.2.1.malformed.treat_as_withdraw",
                "malformed UPDATEs from 192.0.2.1 (treat_as_withdraw): 3",
            ),
        ] {
            let row = checks.iter().find(|c| c.name == name).unwrap();
            assert_eq!(row.status, CheckStatus::Ok);
            assert!(row.detail.contains(fragment) && row.detail.contains("rbgp metrics"));
        }
        assert!(Events::read("bgp_log_lines_dropped_total 0\n\
            bgp_grpc_tls_handshake_failures_total{reason=\"unknown_issuer\"} 0\n\
            bgp_grpc_authz_decisions_total{result=\"handler_ok\",tier=\"operator_only\"} 900\n\
            bgp_grpc_authz_decisions_total{result=\"handler_invalid_argument\",tier=\"sensitive_read\"} 7\n\
            bgp_update_malformed_total{peer=\"192.0.2.1\",disposition=\"session_reset\"} 0")
            .checks(None).is_empty());
    }

    #[test]
    fn only_a_live_generation_for_the_same_owner_clears_expiry() {
        let sample = "bgp_injection_lease_expiries_total{owner=\"controller\"} 2";
        let lease = |owner: &str, ms| InjectionLeaseEntry {
            owner: owner.into(),
            lease_remaining_ms: ms,
            ..Default::default()
        };
        let history = Events::read(
            r#"bgp_injection_lease_expiries_total{owner="literal:_other"} 1
bgp_injection_lease_expiries_total{owner="_other"} 2"#,
        )
        .checks(Some(&[lease("_other", 1)]));
        assert_eq!(history.len(), 1);
        assert!(history[0].detail.contains("aggregated"));
        let checks = |rows: &[InjectionLeaseEntry]| Events::read(sample).checks(Some(rows));
        assert!(checks(&[lease("controller", 1)]).is_empty());
        assert!(
            checks(&[lease("other", 9), lease("controller", 0)])[0]
                .detail
                .contains("no live replacement")
        );
        assert!(
            Events::read(sample).checks(None)[0]
                .detail
                .contains("unknown")
        );
        assert!(
            Events::read("bgp_injection_lease_expiries_total{owner=\"_other\"} 1")
                .checks(Some(&[]))[0]
                .detail
                .contains("aggregated")
        );
    }
}
