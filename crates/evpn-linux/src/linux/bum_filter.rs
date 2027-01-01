//! Bridge-port BUM suppression via `RTM_SETLINK` / `AF_BRIDGE`.
//!
//! Like the AC gate, write only the intended attributes under nested
//! `IFLA_PROTINFO`. A slave-data `RTM_NEWLINK` fires `NETDEV_CHANGE`
//! and can reopen an already disabled single-active port.
//!
//! ## Idempotence + ordering
//!
//! The reconciler computes a `BumPortFlagPlan` per ifindex, diffs it
//! against the prior plan, and only emits `SetBumPortFlags` ops for
//! changed ifindexes. So this layer doesn't need to dedupe — every
//! call corresponds to a real intended flag transition.
//!
//! ## Failure surface
//!
//! - `EOPNOTSUPP` → [`DataplaneError::KernelTooOld`], naming the
//!   required `bcast_flood` feature (upstream Linux 4.12). The errno
//!   does not establish the kernel version or exact unsupported feature.
//!   The kernel gives the same answer for a port that is in no bridge, so
//!   the reconciler repeats a refused suppression a few times.
//! - `EPERM` / `EACCES` → [`DataplaneError::PermissionDenied`].
//! - `ENODEV` (ifindex stale) → [`DataplaneError::LinkNotFound`].
//! - Other → [`DataplaneError::Other`] for the actor's backoff.

use netlink_packet_core::{DefaultNla, Nla};
use netlink_packet_route::AddressFamily;
use netlink_packet_route::link::{InfoBridgePort, LinkAttribute, LinkMessage, LinkProtoInfoBridge};

use super::netlink_request::netlink_errno;
use super::request::{FdbRequest, LinkWrite};
use crate::bum_filter::BumPortFlags;
use crate::error::DataplaneError;

/// Apply [`BumPortFlags`] to the bridge port at `ifindex` via a
/// single `RTM_SETLINK`. Returns `Ok(())` on `NLM_F_ACK`,
/// [`DataplaneError::Unconfirmed`] on timeout or closed reply stream,
/// or a classified [`DataplaneError`] on kernel NACK.
pub(crate) async fn apply_bum_port_flags(
    request: &mut FdbRequest,
    ifindex: u32,
    flags: BumPortFlags,
) -> Result<(), DataplaneError> {
    if ifindex == 0 {
        return Err(DataplaneError::InvalidArgument(
            "SetBumPortFlags ifindex 0 is invalid".to_string(),
        ));
    }

    let mut message = LinkMessage::default();
    message.header.index = ifindex;
    message.header.interface_family = AddressFamily::Bridge;
    let flag = |attr: InfoBridgePort| {
        let mut value = vec![0; attr.value_len()];
        attr.emit_value(&mut value);
        LinkProtoInfoBridge::Other(DefaultNla::new(attr.kind(), value))
    };
    message.attributes.push(LinkAttribute::ProtoInfoBridge(vec![
        flag(InfoBridgePort::UnicastFlood(flags.unicast_flood)),
        flag(InfoBridgePort::MulticastFlood(flags.multicast_flood)),
        flag(InfoBridgePort::BroadcastFlood(flags.broadcast_flood)),
    ]));

    request
        .write_link_with(LinkWrite::SetLink, message, |e| {
            classify_set_port_error(e, ifindex)
        })
        .await
}

fn classify_set_port_error(e: &rtnetlink::Error, ifindex: u32) -> DataplaneError {
    classify_set_port_errno(netlink_errno(e), e.to_string(), ifindex)
}

fn classify_set_port_errno(errno: Option<i32>, msg: String, ifindex: u32) -> DataplaneError {
    match errno {
        Some(libc::EOPNOTSUPP) => {
            // Broadcast flood control arrived in upstream Linux 4.12;
            // EOPNOTSUPP alone does not identify the unsupported feature.
            DataplaneError::KernelTooOld {
                feature: "IFLA_BRPORT_BCAST_FLOOD (Linux ≥4.12)".to_string(),
            }
        }
        Some(libc::EPERM | libc::EACCES) => DataplaneError::PermissionDenied(msg),
        Some(libc::ENODEV) => {
            // The ifindex the operator can act on, plus the underlying
            // errno text for context. Without the ifindex the report is
            // an opaque blob no operator can correlate.
            DataplaneError::LinkNotFound {
                name: format!("bridge port ifindex {ifindex} ({msg})"),
            }
        }
        _ => DataplaneError::Other(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The full netlink round-trip lives in the privileged netns
    // spike at `tests/scripts/netns-bum-filter-spike.sh`; the
    // logic worth pinning at the unit-test level is the rtnetlink
    // error → `DataplaneError` classification, which is what
    // operators see when something goes wrong.

    fn netlink_error(errno: i32) -> rtnetlink::Error {
        let mut message = netlink_packet_core::ErrorMessage::default();
        message.code = std::num::NonZeroI32::new(-errno);
        rtnetlink::Error::NetlinkError(message)
    }

    #[test]
    fn classifies_eopnotsupp_as_kernel_too_old_with_bcast_flood_feature() {
        let err = classify_set_port_error(&netlink_error(libc::EOPNOTSUPP), 10);
        match err {
            DataplaneError::KernelTooOld { feature } => {
                assert_eq!(feature, "IFLA_BRPORT_BCAST_FLOOD (Linux ≥4.12)");
            }
            other => panic!("expected KernelTooOld, got {other:?}"),
        }
    }

    #[test]
    fn classifies_eperm_as_permission_denied() {
        let err = classify_set_port_error(&netlink_error(libc::EPERM), 10);
        assert!(matches!(err, DataplaneError::PermissionDenied(_)));
    }

    #[test]
    fn classifies_enodev_as_link_not_found_with_ifindex_in_name() {
        let err = classify_set_port_error(&netlink_error(libc::ENODEV), 42);
        match err {
            DataplaneError::LinkNotFound { name } => {
                assert!(
                    name.contains("ifindex 42"),
                    "ENODEV must surface the targeted ifindex in `name`, got {name}"
                );
            }
            other => panic!("expected LinkNotFound, got {other:?}"),
        }
    }

    #[test]
    fn classifies_other_as_other() {
        let err = classify_set_port_error(&rtnetlink::Error::RequestFailed, 10);
        assert!(matches!(err, DataplaneError::Other(_)));
    }

    #[test]
    fn classifies_by_errno_independent_of_strerror_text() {
        // musl strerror(EOPNOTSUPP) is "Not supported", not glibc's
        // "Operation not supported". Classification must use the numeric
        // errno, never the C library's error text.
        for text in ["Not supported", "arbitrary non-english text", ""] {
            assert!(
                matches!(
                    classify_set_port_errno(Some(libc::EOPNOTSUPP), text.to_string(), 10),
                    DataplaneError::KernelTooOld { ref feature }
                        if feature == "IFLA_BRPORT_BCAST_FLOOD (Linux ≥4.12)"
                ),
                "EOPNOTSUPP with text {text:?} must classify as KernelTooOld"
            );
            assert!(
                matches!(
                    classify_set_port_errno(Some(libc::EACCES), text.to_string(), 10),
                    DataplaneError::PermissionDenied(_)
                ),
                "EACCES with text {text:?} must classify as PermissionDenied"
            );
            assert!(
                matches!(
                    classify_set_port_errno(Some(libc::ENODEV), text.to_string(), 42),
                    DataplaneError::LinkNotFound { ref name } if name.contains("ifindex 42")
                ),
                "ENODEV with text {text:?} must classify as LinkNotFound"
            );
        }
        // Without a matching errno, glibc-shaped text must not trigger a
        // false positive.
        assert!(matches!(
            classify_set_port_errno(None, "Operation not supported".to_string(), 10),
            DataplaneError::Other(_)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_bum_write_returns_unconfirmed_and_retires_socket() {
        let mut request =
            FdbRequest::from_handle(super::super::scripted_socket::handle(|_| vec![]));
        let result = tokio::time::timeout(
            super::super::request::WRITE_TIMEOUT * 2,
            apply_bum_port_flags(&mut request, 10, BumPortFlags::suppress_all()),
        )
        .await
        .expect("BUM write must not outlive its deadline");
        assert!(
            matches!(result, Err(DataplaneError::Unconfirmed(_))),
            "expected Unconfirmed on silent peer, got {result:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn closed_connection_on_bum_write_returns_unconfirmed() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let mut write = Box::pin(apply_bum_port_flags(
            &mut request,
            10,
            BumPortFlags::suppress_all(),
        ));
        std::future::poll_fn(|cx| match write.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(other) => {
                panic!("write completed before connection closed: {other:?}")
            }
        })
        .await;
        drop(connection);
        let err = write.await.expect_err("closed stream must not return Ok");
        assert!(
            matches!(err, DataplaneError::Unconfirmed(_)),
            "expected Unconfirmed on closed stream, got {err:?}"
        );
    }
}
