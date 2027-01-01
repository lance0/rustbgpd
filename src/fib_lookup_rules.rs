//! Whether any Linux routing policy rule looks up a FIB table. Without one,
//! routes in the table are installed and carry no traffic.

use rustbgpd_api::proto::FibLookupRule;

/// What one address family's rules select.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct Rules {
    tables: std::collections::BTreeSet<u32>,
    /// An `l3mdev` rule selects the table of whichever VRF carries the packet.
    l3mdev: bool,
}

/// `vrf_tables` is `None` when the VRF devices could not be read.
#[cfg(target_os = "linux")]
fn rule_for(table_id: u32, rules: Option<&Rules>, vrf_tables: Option<&[u32]>) -> FibLookupRule {
    let Some(rules) = rules else {
        return FibLookupRule::Unspecified;
    };
    if rules.tables.contains(&table_id) {
        return FibLookupRule::Present;
    }
    if !rules.l3mdev {
        return FibLookupRule::None;
    }
    match vrf_tables {
        None => FibLookupRule::Unspecified,
        Some(tables) if tables.contains(&table_id) => FibLookupRule::Present,
        Some(_) => FibLookupRule::None,
    }
}

/// The IPv4 and IPv6 answer for each table, in order. A rule counts whatever
/// traffic it selects. Anything that cannot be read is `Unspecified`.
pub(crate) async fn read(table_ids: &[u32]) -> Vec<(FibLookupRule, FibLookupRule)> {
    #[cfg(target_os = "linux")]
    if !table_ids.is_empty()
        && let Ok(Some((ipv4, ipv6, vrf_tables))) =
            tokio::time::timeout(std::time::Duration::from_secs(2), linux::read()).await
    {
        return table_ids
            .iter()
            .map(|&id| {
                let answer = |rules| rule_for(id, rules, vrf_tables.as_deref());
                (answer(ipv4.as_ref()), answer(ipv6.as_ref()))
            })
            .collect();
    }
    vec![(FibLookupRule::Unspecified, FibLookupRule::Unspecified); table_ids.len()]
}

#[cfg(target_os = "linux")]
mod linux {
    use netlink_packet_route::link::{InfoData, InfoVrf, LinkAttribute, LinkInfo};
    use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use rtnetlink::Handle;

    use super::Rules;
    use crate::netlink_request::collect_dump_message;

    pub(super) type Read = (Option<Rules>, Option<Rules>, Option<Vec<u32>>);

    pub(super) async fn read() -> Option<Read> {
        let (mut connection, handle, _) = rtnetlink::new_connection().ok()?;
        // Linux reports a failed dump in its `NLMSG_DONE`. Without the message
        // the failure would look like an empty list, and so like no rule.
        connection.set_forward_done(true);
        let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        Some(read_from(&handle).await)
    }

    pub(super) async fn read_from(handle: &Handle) -> Read {
        let ipv4 = rules(handle, AddressFamily::Inet).await;
        let ipv6 = rules(handle, AddressFamily::Inet6).await;
        let l3mdev = [&ipv4, &ipv6]
            .into_iter()
            .flatten()
            .any(|rules| rules.l3mdev);
        let vrf_tables = if l3mdev {
            vrf_tables(handle).await
        } else {
            Some(Vec::new())
        };
        (ipv4, ipv6, vrf_tables)
    }

    async fn rules(handle: &Handle, family: AddressFamily) -> Option<Rules> {
        let mut query = RuleMessage::default();
        query.header.family = family;
        let mut out = Rules::default();
        collect_dump_message(
            handle,
            "rule",
            RouteNetlinkMessage::GetRule(query).into(),
            |message| matches!(message, RouteNetlinkMessage::NewRule(_)),
            None,
            &mut out,
            |message, out| {
                if let RouteNetlinkMessage::NewRule(rule) = message {
                    add_rule(out, rule);
                }
            },
        )
        .await
        .ok()?;
        Some(out)
    }

    fn add_rule(out: &mut Rules, rule: &RuleMessage) {
        if rule.header.action != RuleAction::ToTable {
            return;
        }
        let mut table = u32::from(rule.header.table);
        for attribute in &rule.attributes {
            match attribute {
                RuleAttribute::Table(id) => table = *id,
                RuleAttribute::L3MDev(true) => out.l3mdev = true,
                _ => {}
            }
        }
        out.tables.insert(table);
    }

    async fn vrf_tables(handle: &Handle) -> Option<Vec<u32>> {
        let links = rustbgpd_evpn_linux::read_every_link(handle).await.ok()?;
        Some(
            links
                .iter()
                .flat_map(|link| &link.attributes)
                .filter_map(|attribute| match attribute {
                    LinkAttribute::LinkInfo(infos) => Some(infos),
                    _ => None,
                })
                .flatten()
                .filter_map(|info| match info {
                    LinkInfo::Data(InfoData::Vrf(data)) => Some(data),
                    _ => None,
                })
                .flatten()
                .filter_map(|data| match data {
                    InfoVrf::TableId(id) => Some(*id),
                    _ => None,
                })
                .collect(),
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_unused_only_when_every_way_to_it_was_read() {
        let plain = Rules {
            tables: [254, 255, 1000].into(),
            l3mdev: false,
        };
        let vrf = Rules {
            tables: [0, 254].into(),
            l3mdev: true,
        };
        for (rules, vrf_tables, expected) in [
            (Some(&plain), Some(&[][..]), FibLookupRule::Present),
            (Some(&vrf), Some(&[10][..]), FibLookupRule::None),
            (Some(&vrf), Some(&[10, 1000][..]), FibLookupRule::Present),
            (Some(&vrf), None, FibLookupRule::Unspecified),
            (None, Some(&[1000][..]), FibLookupRule::Unspecified),
        ] {
            assert_eq!(rule_for(1000, rules, vrf_tables), expected, "{rules:?}");
        }
        assert_eq!(rule_for(1001, Some(&plain), None), FibLookupRule::None);
    }

    /// Linux ends a dump it refuses, for example of IPv6 rules with IPv6 off,
    /// with an error in `NLMSG_DONE` and no rows.
    #[tokio::test]
    async fn a_refused_rule_dump_is_unknown_and_not_an_empty_list() {
        use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
        use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
        use rtnetlink::packet_core::{DoneMessage, NLM_F_MULTIPART, NetlinkPayload};

        let handle = crate::scripted_socket::handle(|request| {
            let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRule(query)) =
                &request.payload
            else {
                panic!("unexpected request: {request:?}");
            };
            let mut done = DoneMessage::default();
            let mut rows = Vec::new();
            if query.header.family == AddressFamily::Inet {
                let mut rule = RuleMessage::default();
                rule.header.action = RuleAction::ToTable;
                rule.attributes.push(RuleAttribute::Table(1000));
                rows.push(NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(
                    rule,
                )));
            } else {
                done.code = -libc::EAFNOSUPPORT;
            }
            rows.push(NetlinkPayload::Done(done));
            rows.into_iter().map(|row| (row, NLM_F_MULTIPART)).collect()
        });
        let (ipv4, ipv6, vrf_tables) = linux::read_from(&handle).await;
        let answer = |id, rules| rule_for(id, rules, vrf_tables.as_deref());
        assert_eq!(answer(1000, ipv4.as_ref()), FibLookupRule::Present);
        assert_eq!(answer(1001, ipv4.as_ref()), FibLookupRule::None);
        assert_eq!(answer(1000, ipv6.as_ref()), FibLookupRule::Unspecified);
    }

    /// Every network namespace starts with a rule for `main`.
    #[tokio::test]
    async fn the_rules_of_this_host_are_read() {
        let answers = read(&[254, 4_000_000_001]).await;
        assert_eq!(answers[0].0, FibLookupRule::Present);
        assert_eq!(answers[1].0, FibLookupRule::None);
    }
}
