//! Kernel multicast is a hint. Typed notifications drop SRH tag and flags,
//! so suppress one echo per write and recheck every other notification,
//! even a typed-equal row, against the actual row. Revisit receipts in
//! pages after a lost event.
use super::{BTreeMap, Duration, Instant, IpAddr, Table, VpnPrefix};
use rustbgpd_evpn_linux::linux::srv6::EncapChange;
use tokio::sync::broadcast::{Receiver, error::TryRecvError};

pub(super) struct Drift {
    events: Receiver<Option<EncapChange>>,
    fallback: Instant,
}
impl Drift {
    pub(super) fn new(events: Receiver<Option<EncapChange>>) -> Self {
        Self {
            events,
            fallback: Instant::now(),
        }
    }
    pub(super) fn poll(&mut self, tables: &mut BTreeMap<u32, Table>) {
        for _ in 0..super::PAGE * 2 {
            match self.events.try_recv() {
                Ok(Some(change)) => {
                    if let Some(table) = tables.get_mut(&change.table) {
                        table.invalidate(change);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Closed) if Instant::now() < self.fallback => break,
                Ok(None) | Err(TryRecvError::Lagged(_) | TryRecvError::Closed) => {
                    self.fallback = Instant::now() + Duration::from_secs(60);
                    for table in tables.values_mut() {
                        table.audit();
                    }
                    break;
                }
            }
        }
    }
}
impl Table {
    pub(super) fn invalidate(&mut self, change: EncapChange) {
        let len = change.len;
        let p = match change.prefix {
            IpAddr::V4(addr) => VpnPrefix::V4 { addr, len },
            IpAddr::V6(addr) => VpnPrefix::V6 { addr, len },
        };
        let Some(entry) = self.entries.get_mut(&p) else {
            return;
        };
        // One notification consumes one expected echo. Any other notification
        // drops a stale expectation so it cannot hide the next replacement.
        let expected = std::mem::take(&mut entry.echo_expected);
        let Some(installed) = entry.installed else {
            return;
        };
        if expected && change.current == Some(installed.row) {
            return;
        }
        // A typed-equal row without an expectation may differ in raw SRH tag
        // or flags; only a strict table read can prove it is still ours.
        entry.verify = true;
        self.pending.insert(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::srv6_edge::SID_METRIC;
    use rustbgpd_evpn_linux::linux::srv6::{Mode, Route};
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::sync::broadcast;

    fn address(n: u16) -> Ipv4Addr {
        let [hi, lo] = n.to_be_bytes();
        Ipv4Addr::new(10, hi, lo, 1)
    }
    fn prefix(n: u16) -> VpnPrefix {
        VpnPrefix::v4(address(n), 32).unwrap()
    }
    fn service() -> Ipv6Addr {
        "fd00:2:2:1::".parse().unwrap()
    }
    fn row(n: u16, sid: Ipv6Addr) -> Route {
        Route::encap(
            IpAddr::V4(address(n)),
            32,
            10,
            sid,
            Mode::EncapRed,
            2,
            SID_METRIC,
        )
    }
    fn change(p: VpnPrefix, current: Option<Route>) -> EncapChange {
        match p {
            VpnPrefix::V4 { addr, len } => EncapChange {
                table: 10,
                prefix: IpAddr::V4(addr),
                len,
                current,
            },
            VpnPrefix::V6 { addr, len } => EncapChange {
                table: 10,
                prefix: IpAddr::V6(addr),
                len,
                current,
            },
        }
    }
    fn installed(p: VpnPrefix, row: Route) -> Table {
        let mut table = Table::new(0, 10, Mode::EncapRed);
        table.adopt(row, 0, 3);
        assert_eq!(table.entries[&p].installed.map(|i| i.row), Some(row));
        table
    }

    #[test]
    fn one_expected_echo_is_quiet_and_the_next_identical_notification_verifies() {
        let p = prefix(1);
        let r = row(1, service());
        let mut table = installed(p, r);
        table.entries.get_mut(&p).unwrap().echo_expected = true;
        table.invalidate(change(p, Some(r)));
        assert!(!table.busy());
        assert!(!table.entries[&p].verify);
        assert!(!table.entries[&p].echo_expected);
        table.invalidate(change(p, Some(r)));
        assert!(table.entries[&p].verify);
        assert_eq!(table.pending, BTreeSet::from([p]));
    }

    #[test]
    fn mismatched_and_deleted_notifications_clear_a_stale_echo_expectation() {
        let p = prefix(2);
        let r = row(2, service());
        let other = row(2, "fd00:3:3:1::".parse().unwrap());
        let mut table = installed(p, r);
        table.entries.get_mut(&p).unwrap().echo_expected = true;
        table.invalidate(change(p, Some(other)));
        assert!(table.entries[&p].verify);
        assert!(!table.entries[&p].echo_expected);
        table.entries.get_mut(&p).unwrap().verify = false;
        table.pending.clear();
        table.invalidate(change(p, Some(r)));
        assert!(
            table.entries[&p].verify,
            "stale expectation must not hide a later identical row"
        );

        let p = prefix(3);
        let r = row(3, service());
        let mut table = installed(p, r);
        table.entries.get_mut(&p).unwrap().echo_expected = true;
        table.invalidate(change(p, None));
        assert!(table.entries[&p].verify);
        assert!(!table.entries[&p].echo_expected);
        table.entries.get_mut(&p).unwrap().verify = false;
        table.pending.clear();
        table.invalidate(change(p, Some(r)));
        assert!(table.entries[&p].verify);
    }

    #[test]
    fn adopted_rows_are_not_echo_expected() {
        let p = prefix(4);
        let r = row(4, service());
        let mut table = installed(p, r);
        assert!(!table.entries[&p].echo_expected);
        table.invalidate(change(p, Some(r)));
        assert!(table.entries[&p].verify);
    }

    #[test]
    fn own_echoes_do_not_queue_verification_for_a_large_install() {
        let count = super::super::PAGE * 16;
        let count = u16::try_from(count).unwrap();
        let mut table = Table::new(0, 10, Mode::EncapRed);
        for n in 0..count {
            let p = prefix(n);
            let r = row(n, service());
            table.adopt(r, u64::from(n), 3);
            table.entries.get_mut(&p).unwrap().echo_expected = true;
        }
        for n in 0..count {
            let p = prefix(n);
            let r = row(n, service());
            table.invalidate(change(p, Some(r)));
        }
        assert!(table.pending.is_empty());
        assert!(table.entries.values().all(|entry| !entry.verify));
        assert!(table.entries.values().all(|entry| !entry.echo_expected));
        assert_eq!(table.counts.installed_routes, u64::from(count));
    }

    #[test]
    fn poll_consumes_notifications_in_order_and_audits_on_lag() {
        let p = prefix(5);
        let r = row(5, service());
        let mut table = installed(p, r);
        table.entries.get_mut(&p).unwrap().echo_expected = true;
        let (tx, rx) = broadcast::channel(2);
        let mut drift = Drift {
            events: rx,
            fallback: Instant::now(),
        };
        let mut tables = BTreeMap::from([(10, table)]);
        tx.send(Some(change(p, Some(r)))).unwrap();
        drift.poll(&mut tables);
        assert!(!tables[&10].busy());
        tx.send(Some(change(p, Some(r)))).unwrap();
        drift.poll(&mut tables);
        assert!(tables[&10].entries[&p].verify);
        tables
            .get_mut(&10)
            .unwrap()
            .entries
            .get_mut(&p)
            .unwrap()
            .verify = false;
        tables.get_mut(&10).unwrap().pending.clear();
        for _ in 0..3 {
            tx.send(Some(change(p, None))).unwrap();
        }
        drift.poll(&mut tables);
        assert!(tables[&10].scan.as_ref().unwrap().verify);
        assert_eq!(
            tables[&10].scan.as_ref().unwrap().after,
            std::ops::Bound::Unbounded
        );
    }
}
