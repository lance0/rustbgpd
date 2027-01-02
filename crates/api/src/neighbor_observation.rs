//! Shared by the server bindings and the CLI's client-only bindings.
use crate::proto::{NeighborRibStatus as Status, NeighborState};

/// Session inventory and RIB summary are consecutive reads. Each deadline
/// covers admission and reply; the dashboard budgets both before delivery.
pub const PEER_MANAGER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
pub(crate) const RIB_SNAPSHOT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

impl NeighborState {
    /// The VRF the neighbor is in, `None` for the global table.
    #[must_use]
    pub fn vrf(&self) -> Option<&str> {
        self.config.as_ref()?.vrf.as_deref()
    }

    /// Status for display, including responses from older servers.
    #[must_use]
    pub fn rib_status_label(&self) -> &'static str {
        match Status::try_from(self.rib_status) {
            Ok(Status::Unspecified)
                if self.learned_peer_address.is_empty()
                    && self
                        .config
                        .as_ref()
                        .is_some_and(|c| c.address.is_empty() && !c.interface.is_empty()) =>
            {
                "unbound"
            }
            Ok(Status::Unspecified | Status::Available) => "available",
            Ok(Status::Unbound) => "unbound",
            Ok(Status::Timeout) => "timeout",
            Ok(Status::Unavailable) | Err(_) => "unavailable",
        }
    }

    /// Older servers omitted zero on the wire and never returned partial rows.
    #[must_use]
    pub fn observed_prefixes_sent(&self) -> Option<u64> {
        match Status::try_from(self.rib_status) {
            Ok(Status::Unspecified) if self.rib_status_label() == "available" => {
                Some(self.prefixes_sent.unwrap_or_default())
            }
            Ok(Status::Available) => self.prefixes_sent,
            _ => None,
        }
    }
}

/// Keep the first failed page visible even if the page contains no rows.
#[must_use]
pub fn merge_rib_status(current: &'static str, page: i32) -> &'static str {
    if current != "available" {
        return current;
    }
    match Status::try_from(page) {
        Ok(Status::Available | Status::Unspecified) => "available",
        Ok(Status::Timeout) => "timeout",
        _ => "unavailable",
    }
}
