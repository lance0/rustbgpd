//! FSM diagnostic error types.

use thiserror::Error;

/// Diagnostic descriptions embedders can construct for logging.
///
/// The FSM does not return this type. [`crate::Session::handle_event`]
/// returns actions, including [`crate::Action::SendNotification`] for
/// protocol errors. [`crate::negotiation::validate_open`] returns the
/// notification itself on failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FsmError {
    /// Peer's OPEN message failed validation (bad ASN, hold time, etc.).
    #[error("OPEN validation failed: {reason}")]
    OpenValidationFailed {
        /// Human-readable description of the validation failure.
        reason: String,
    },

    /// An event was received that is invalid for the current FSM state.
    #[error("unexpected event {event} in state {state}")]
    UnexpectedEvent {
        /// Name of the unexpected event.
        event: &'static str,
        /// FSM state when the event arrived.
        state: &'static str,
    },
}
