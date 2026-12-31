//! Error types for the EVPN Linux dataplane reconciler.

use std::net::IpAddr;

use rustbgpd_evpn::{EvpnInstanceId, MacAddress};

/// Errors returned by [`crate::Dataplane`] implementations.
///
/// These errors are *operational* — they describe what happened to the
/// kernel apply, not what's wrong with the desired intent. Per
/// ADR-0054 §8, dataplane failures must not mutate `EvpnInstance`; they
/// surface as report rows the daemon turns into logs and metrics.
#[derive(Debug, thiserror::Error)]
pub enum DataplaneError {
    /// Underlying I/O / netlink transport failure. Retried with
    /// exponential backoff.
    #[error("kernel I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The kernel rejected an operation as malformed — the wrong
    /// arguments were passed, or a flag isn't supported. Not retried;
    /// surfaced to the operator as a configuration / kernel-version
    /// problem.
    #[error("kernel rejected operation: {0}")]
    InvalidArgument(String),

    /// The expected bridge / VXLAN link does not exist. The instance
    /// will be reported `NotReady` until the operator creates it.
    #[error("link not found: {name}")]
    LinkNotFound {
        /// Link name or ifindex string the operation referenced.
        name: String,
    },

    /// The port and its FDB rows can still exist. Retry when a probe
    /// resolves the target, without treating the device as deleted.
    #[error("fixed VXLAN port for VNI {0} has no local address")]
    VxlanLocalAddressMissing(EvpnInstanceId),

    /// The netlink call returned `EOPNOTSUPP`. The `feature` string
    /// names an expected feature, such as bridge/VXLAN externally learned
    /// FDB programming (`NTF_EXT_LEARNED`, upstream Linux 4.12) or
    /// `IFLA_BRPORT_BCAST_FLOOD` (upstream Linux 4.12). This is not a
    /// kernel-version probe or proof of which feature was unsupported.
    /// Permanent class — the affected op is suppressed until either
    /// the op shape changes or the operator upgrades the kernel.
    #[error("kernel too old: {feature} not supported")]
    KernelTooOld {
        /// Feature identifier the operation needs (kernel attribute,
        /// flag, or ABI surface).
        feature: String,
    },

    /// The kernel rejected the operation with `EPERM` / `EACCES` —
    /// the daemon process lacks `CAP_NET_ADMIN` (or some other
    /// privilege), or an LSM (`SELinux`, `AppArmor`) is denying the
    /// netlink call. Permanent class — retrying without an
    /// out-of-band privilege fix would just hammer the kernel.
    #[error("permission denied: {0} (CAP_NET_ADMIN missing or LSM-blocked)")]
    PermissionDenied(String),

    /// An FDB operation conflicts with an existing local or foreign row
    /// in its `(VNI, MAC, VLAN)` scope. Unscoped bridge operations
    /// also affect VLAN siblings; the apply path preserves them and retries.
    #[error("MAC {mac} in VNI {vni} conflicts with an existing local or foreign FDB entry")]
    LocalMacConflict {
        /// Affected VNI.
        vni: EvpnInstanceId,
        /// Conflicting MAC.
        mac: MacAddress,
    },

    /// A remote VTEP IP could not be programmed (e.g., a v6 destination
    /// on a v4-only VXLAN port). Surfaced as `NotReady` for the
    /// affected instance.
    #[error("VTEP destination {dst} unsupported for instance {vni}")]
    UnsupportedVtepDestination {
        /// VNI the program attempt targeted.
        vni: EvpnInstanceId,
        /// Destination IP that was rejected.
        dst: IpAddr,
    },

    /// The netlink request was admitted but its kernel outcome is
    /// unknown — the reply stream closed, the deadline expired, or the
    /// reply was malformed. The write may or may not have landed, so
    /// the actor retains the attempted operation and settles it against
    /// a fresh complete snapshot before any dependent write, reap, or
    /// drain. Transient class: settlement decides retry vs. completion.
    #[error("kernel outcome unconfirmed: {0}")]
    Unconfirmed(String),
    /// Raw nexthop write, not the FDB row that might eventually name it.
    #[error("nexthop write unconfirmed: {0}")]
    UnconfirmedNexthop(String),

    /// No reply to an L3 neighbor replace sent without `NDA_PROTOCOL`.
    #[error("unstamped neighbor write unconfirmed: {0}")]
    UnconfirmedUnstamped(String),

    /// The unmarked neighbor was acknowledged, but restoring its mark failed.
    #[error("neighbor installed without confirming its ownership mark: {0}")]
    NeighborStampFailed(#[source] Box<Self>),

    /// A pre-write kernel check or lookup received no answer before its
    /// deadline or its reply stream closed. No mutation was sent, so no
    /// write outcome is pending settlement, but the pass stops further FDB
    /// writes instead of waiting out the deadline for every remaining MAC.
    /// An interrupted or overrun FDB guard dump (`NLM_F_DUMP_INTR` /
    /// `NLMSG_OVERRUN`, reported as `DumpError::Incomplete`) also maps here
    /// so the reconciler pauses the pass instead of repeating full dumps
    /// against a busy table.
    #[error("kernel check unanswered: {0}")]
    Unanswered(String),

    /// The link inventory does not yet describe the requested bridge or VLAN.
    #[error("local host read waiting for bridge or VLAN binding")]
    HostBindingPending,

    /// Generic kernel-side error not classified above. Retried on the
    /// failed-op backoff schedule.
    #[error("kernel error: {0}")]
    Other(String),
}

impl DataplaneError {
    /// Coarse-grained classification used by the actor to decide
    /// whether to retry, escalate to `NotReady`, or surface verbatim.
    #[must_use]
    pub fn class(&self) -> FailureClass {
        match self {
            Self::Io(_)
            | Self::UnconfirmedNexthop(_)
            | Self::UnconfirmedUnstamped(_)
            | Self::NeighborStampFailed(_)
            | Self::Unconfirmed(_)
            | Self::Unanswered(_)
            | Self::HostBindingPending
            | Self::Other(_) => FailureClass::Transient,
            Self::InvalidArgument(_)
            | Self::LinkNotFound { .. }
            | Self::VxlanLocalAddressMissing(_)
            | Self::KernelTooOld { .. }
            | Self::PermissionDenied(_)
            | Self::UnsupportedVtepDestination { .. } => FailureClass::Permanent,
            Self::LocalMacConflict { .. } => FailureClass::Conflict,
        }
    }

    /// `true` when the kernel stopped answering on the FDB socket (either
    /// an unanswered write [`Self::Unconfirmed`] or an unanswered pre-write
    /// check [`Self::Unanswered`]), so the current pass stops its remaining
    /// planned FDB, port, and managed-device writes rather than timing out
    /// once per entry. An unanswered check does not stop the pass's drift
    /// check or leftover cleanup: they have their own stop and per-VNI
    /// rotation so one silent device cannot block cleanup on healthy devices.
    #[must_use]
    pub(crate) fn stops_fdb_pass(&self) -> bool {
        matches!(self, Self::Unconfirmed(_) | Self::Unanswered(_))
    }

    /// `true` when the kernel rejected the form of a read: kernels before
    /// 4.20 cannot read one bridge FDB row, and kernels before 5.6 cannot
    /// read the VLAN database. A retry gets the same answer.
    pub(crate) fn is_unsupported_read(&self) -> bool {
        matches!(self, Self::Io(error)
            if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)))
    }
}

/// Failure of a topology probe as a whole.
///
/// This is deliberately distinct from an
/// [`InstanceProbe::NotReady`](crate::snapshot::InstanceProbe::NotReady)
/// verdict for a topology the kernel reported and that does not match
/// the configuration. A `NotReady` verdict is evidence that an instance
/// is absent; a probe error is the absence of evidence. The reconcile
/// actor must treat every instance's readiness as unknown when it
/// receives one: it plans no
/// writes, withdraws nothing it owns, and keeps the last accepted verdicts
/// visible for reporting.
#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    /// The primary kernel link inventory dump failed. No per-instance
    /// verdict exists.
    #[error("kernel link inventory dump failed: {0}")]
    LinkInventory(#[source] DataplaneError),

    /// The optional `AF_BRIDGE` VLAN/tunnel extension dump failed while a
    /// bound VLAN-aware (ADR-0089) or SVD instance's readiness depends on
    /// it. Legacy (non-VLAN-aware) instances never read those rows.
    #[error(
        "bridge VLAN/tunnel inventory dump failed while a VLAN-aware instance requires it: {reason}"
    )]
    VlanInventory {
        /// Underlying netlink error message from the extension dump.
        reason: String,
    },
}

/// How the actor should react to a [`DataplaneError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// Transient — retry on the failed-op backoff schedule.
    Transient,
    /// Permanent — do not retry; mark the affected instance(s)
    /// `NotReady` and wait for an external change (kernel, config).
    Permanent,
    /// `(VNI, MAC)` ownership conflict with a kernel-learned local
    /// entry. Logged + skipped; the periodic dump will re-evaluate
    /// after RFC 7432 mobility resolves the race upstream.
    Conflict,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_is_transient() {
        let err: DataplaneError = std::io::Error::other("boom").into();
        assert_eq!(err.class(), FailureClass::Transient);
    }

    #[test]
    fn link_not_found_is_permanent() {
        let err = DataplaneError::LinkNotFound {
            name: "br100".into(),
        };
        assert_eq!(err.class(), FailureClass::Permanent);
    }

    #[test]
    fn local_mac_conflict_is_its_own_class() {
        let err = DataplaneError::LocalMacConflict {
            vni: EvpnInstanceId::new(100).unwrap(),
            mac: MacAddress::new([1; 6]),
        };
        assert_eq!(err.class(), FailureClass::Conflict);
    }

    #[test]
    fn permission_denied_classifies_permanent() {
        let err = DataplaneError::PermissionDenied("EPERM (Operation not permitted)".into());
        assert_eq!(err.class(), FailureClass::Permanent);
    }
}
