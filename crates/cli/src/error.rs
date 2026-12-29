use std::fmt;

use crate::connection::{CONNECTION_LOST, REPLY_TOO_LARGE, connection_lost, reply_size_error};

/// The `Connect` failure class for a socket that this user cannot open.
pub(crate) const PERMISSION_DENIED: &str = "permission denied";

/// A route that import denied is in no RIB, so an explain cannot find it.
pub(crate) const REJECTED_ROUTES_HINT: &str = "hint: a route that import policy denied is not in \
     the RIB; list those with `rbgp rib received PEER --rejected`";

/// `google.rpc.Status`, the payload of `grpc-status-details-bin`.
#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatus {
    #[prost(message, repeated, tag = "3")]
    details: Vec<prost_types::Any>,
}

/// `google.rpc.ErrorInfo`, reason and domain only.
#[derive(Clone, PartialEq, prost::Message)]
struct ErrorInfo {
    #[prost(string, tag = "1")]
    reason: String,
    #[prost(string, tag = "2")]
    domain: String,
}

/// The `rustbgpd` `google.rpc.ErrorInfo` reason of a status, or `None` when
/// the daemon sent no detail (older daemons) or none from this domain.
pub(crate) fn error_info_reason(status: &tonic::Status, code: tonic::Code) -> Option<String> {
    use prost::Message as _;
    if status.code() != code || status.details().is_empty() {
        return None;
    }
    RpcStatus::decode(status.details())
        .ok()?
        .details
        .iter()
        .filter(|any| any.type_url == "type.googleapis.com/google.rpc.ErrorInfo")
        .filter_map(|any| ErrorInfo::decode(any.value.as_slice()).ok())
        .find(|info| info.domain == "rustbgpd")
        .map(|info| info.reason)
}

pub enum CliError {
    /// Failed to reach the daemon at connect time. `addr` is the endpoint the
    /// CLI actually dialed; `detail` is a short human failure class derived
    /// from the transport error chain (never raw transport debris).
    Connect {
        addr: String,
        detail: String,
    },
    Tls {
        detail: String,
        hint: &'static str,
    },
    Rpc(String),
    Argument(String),
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Connect { addr, detail }
                if detail == PERMISSION_DENIED && addr.starts_with("unix:") =>
            {
                write!(
                    f,
                    "cannot reach rustbgpd at {addr} ({detail})\n  \
                     hint: the socket belongs to the daemon's user; run rbgp with sudo or as that user"
                )
            }
            CliError::Connect { addr, detail } => write!(
                f,
                "cannot reach rustbgpd at {addr} ({detail})\n  \
                 hint: is the daemon running? if it uses a different endpoint, pass -s or set RUSTBGPD_ADDR"
            ),
            CliError::Tls { detail, hint } => write!(f, "TLS error: {detail}\n  hint: {hint}"),
            CliError::Rpc(msg) => write!(f, "{msg}"),
            CliError::Argument(msg) => write!(f, "{msg}"),
            CliError::Io(e) => write!(f, "{e}"),
            CliError::Json(e) => write!(f, "failed to encode JSON output: {e}"),
        }
    }
}

impl fmt::Debug for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl From<tonic::Status> for CliError {
    fn from(s: tonic::Status) -> Self {
        // TLS 1.3 peer alerts can arrive after connect, on the first RPC.
        // Classify only an actual TLS cause, never an ordinary transport close
        // or an application authentication/authorization rejection.
        if matches!(
            s.code(),
            tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::Internal
        ) && let Some((detail, hint)) = crate::connection::tls_failure_class(&s)
        {
            return CliError::Tls {
                detail: detail.into(),
                hint,
            };
        }
        if connection_lost(&s) {
            return CliError::Rpc(CONNECTION_LOST.into());
        }
        // What a caller made of a lost connection, with its own advice.
        if s.message().starts_with(CONNECTION_LOST) {
            return CliError::Rpc(s.message().into());
        }
        // A changing call wraps the same decode failure with its unknown outcome.
        if s.message().starts_with(REPLY_TOO_LARGE) {
            return CliError::Rpc(s.message().into());
        }
        if crate::grpc_size::request_refused(&s) {
            return CliError::Rpc("the daemon refused the request because it exceeds the 4 MiB limit; no change was made".into());
        }
        if let Some(cause) = reply_size_error(&s) {
            return CliError::Rpc(format!(
                "{cause}; narrow the request with a filter or --limit where the command has one"
            ));
        }
        // tonic's `Code` Display strings are full sentences ("The system is
        // not in a state required for the operation's execution: ..."), so
        // every code maps to a short lowercase prefix and the daemon-side
        // message reads as the sentence.
        let prefix = match s.code() {
            // Connect-time unreachability is handled by `CliError::Connect`
            // (with address + failure class). Mid-RPC UNAVAILABLE statuses
            // retain an actionable daemon message when one is present.
            tonic::Code::Unavailable => {
                return CliError::Rpc(if s.message().trim().is_empty() {
                    "temporarily unavailable".into()
                } else {
                    format!("temporarily unavailable: {}", s.message())
                });
            }
            tonic::Code::NotFound => "not found",
            tonic::Code::InvalidArgument => "invalid argument",
            tonic::Code::FailedPrecondition => "precondition failed",
            // Authorization denials carry the daemon's actionable message
            // (principal, role, and the exact config fix); the hint adds
            // only where that surface lives and how changes take effect.
            tonic::Code::PermissionDenied => {
                return CliError::Rpc(format!(
                    "permission denied: {}\n  \
                     hint: gRPC authorization is [security.grpc] daemon config; changes need a \
                     daemon restart, not a reload — see docs/reference/configuration.md",
                    s.message()
                ));
            }
            tonic::Code::Unauthenticated => "unauthenticated",
            tonic::Code::AlreadyExists => "already exists",
            tonic::Code::ResourceExhausted => "resource exhausted",
            tonic::Code::Unimplemented => {
                // The client could not read a compressed reply; the daemon
                // sent it, so do not describe the method as unsupported.
                if crate::grpc_size::response_body_failure(&s) {
                    return CliError::Rpc(s.message().into());
                }
                return CliError::Rpc(if s.message().trim().is_empty() {
                    "not supported by this daemon".into()
                } else {
                    format!("not supported by this daemon: {}", s.message())
                });
            }
            tonic::Code::DeadlineExceeded => "deadline exceeded",
            tonic::Code::Aborted => "aborted",
            tonic::Code::OutOfRange => "out of range",
            tonic::Code::Cancelled => "cancelled",
            tonic::Code::DataLoss => "data loss",
            tonic::Code::Internal | tonic::Code::Unknown | tonic::Code::Ok => "daemon error",
        };
        let message = s.message();
        // EACCES / EROFS. The write hint needs an identified write, most
        // often config persistence under ProtectSystem=strict; a read (an
        // unreadable `.rpol` during `config plan`) gets the neutral one.
        if message.contains("(os error 13)") || message.contains("(os error 30)") {
            // The daemon names the directory and the command itself.
            if message.contains("must be able to write its directory") {
                return CliError::Rpc(format!("{prefix}: {message}"));
            }
            let hint =
                if message.contains("config persistence") || message.contains("failed to write") {
                    "the daemon replaces that file, so its user must be able to write the \
                 directory, not only the file; keep it in a directory of its own that this user \
                 owns, or, if systemd makes the directory read-only, add it to the unit's \
                 ReadWritePaths="
                } else {
                    "the daemon's user cannot access that path; check its ownership \
                 and mode, and the systemd unit's filesystem protections"
                };
            return CliError::Rpc(format!("{prefix}: {message}\n  hint: {hint}"));
        }
        let no_paths_hint = match error_info_reason(&s, tonic::Code::NotFound).as_deref() {
            Some("NO_PATHS") => true,
            // `PEER_NOT_REGISTERED` and other reasons do not point at
            // rejected routes.
            Some(_) => false,
            // Older daemons send no reason; keep their message-based hint.
            None => {
                s.code() == tonic::Code::NotFound && message.starts_with("no paths for prefix ")
            }
        };
        if no_paths_hint {
            return CliError::Rpc(format!("{prefix}: {message}\n  {REJECTED_ROUTES_HINT}"));
        }
        CliError::Rpc(format!("{prefix}: {message}"))
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::Io(e)
    }
}

impl From<serde_json::Error> for CliError {
    fn from(e: serde_json::Error) -> Self {
        CliError::Json(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Status;

    // Every gRPC command routes its `Status` errors through
    // `From<Status>` via `?`, so this mapping is the CLI's single
    // operator-facing error contract. These pin the distinct arms
    // so a regression (reordering the match, dropping a special case, or
    // changing a prefix) is caught centrally rather than per command.

    #[test]
    fn connect_error_renders_address_class_and_hint() {
        let err = CliError::Connect {
            addr: "unix:///var/lib/rustbgpd/grpc.sock".into(),
            detail: "socket does not exist".into(),
        };
        assert_eq!(
            err.to_string(),
            "cannot reach rustbgpd at unix:///var/lib/rustbgpd/grpc.sock (socket does not exist)\n  \
             hint: is the daemon running? if it uses a different endpoint, pass -s or set RUSTBGPD_ADDR"
        );
    }

    #[test]
    fn connect_error_for_an_owner_only_socket_names_sudo() {
        let connect = |addr: &str| {
            CliError::Connect {
                addr: addr.into(),
                detail: PERMISSION_DENIED.into(),
            }
            .to_string()
        };
        let text = connect("unix:///var/lib/rustbgpd/grpc.sock");
        assert!(text.contains("(permission denied)\n  hint: "), "{text}");
        assert!(
            text.contains("the socket belongs to the daemon's user"),
            "{text}"
        );
        assert!(
            text.contains("run rbgp with sudo or as that user"),
            "{text}"
        );
        assert!(!text.contains("is the daemon running"), "{text}");
        // sudo does not help a TCP endpoint.
        let text = connect("http://192.0.2.1:50051");
        assert!(!text.contains("sudo"), "{text}");
        assert!(text.contains("is the daemon running"), "{text}");
    }

    fn status_with_error_info(code: tonic::Code, reason: &str, message: &str) -> Status {
        use prost::Message as _;
        let info = ErrorInfo {
            reason: reason.to_string(),
            domain: "rustbgpd".to_string(),
        };
        let details = RpcStatus {
            details: vec![prost_types::Any {
                type_url: "type.googleapis.com/google.rpc.ErrorInfo".to_string(),
                value: info.encode_to_vec(),
            }],
        };
        Status::with_details(code, message, details.encode_to_vec().into())
    }

    #[test]
    fn a_prefix_without_paths_points_to_the_rejected_routes() {
        // An older daemon sends no ErrorInfo reason: the message still adds
        // the hint.
        let text = CliError::from(Status::not_found(
            "no paths for prefix 192.0.2.0/24 in any Adj-RIB-In",
        ))
        .to_string();
        assert!(
            text.starts_with("not found: no paths for prefix 192.0.2.0/24 in any Adj-RIB-In\n"),
            "{text}"
        );
        assert!(text.contains("rbgp rib received PEER --rejected"), "{text}");
    }

    #[test]
    fn no_paths_reason_adds_the_rejected_routes_hint() {
        let message = "prefix 192.0.2.0/24 has no candidates in any Adj-RIB-In";
        let text = CliError::from(status_with_error_info(
            tonic::Code::NotFound,
            "NO_PATHS",
            message,
        ))
        .to_string();
        assert_eq!(
            text,
            format!("not found: {message}\n  {REJECTED_ROUTES_HINT}")
        );
    }

    #[test]
    fn peer_not_registered_reason_does_not_suggest_rejected_routes() {
        // A structured reason takes precedence even with legacy hint wording.
        let message = "no paths for prefix 192.0.2.0/24: peer not registered";
        let text = CliError::from(status_with_error_info(
            tonic::Code::NotFound,
            "PEER_NOT_REGISTERED",
            message,
        ))
        .to_string();
        assert_eq!(text, format!("not found: {message}"));
        assert!(!text.contains("--rejected"), "{text}");
    }

    #[test]
    fn unavailable_preserves_nonempty_server_reason() {
        let err = CliError::from(Status::unavailable(
            "config persistence queue busy — refusing mutation to avoid drift",
        ));
        assert!(matches!(err, CliError::Rpc(_)));
        assert_eq!(
            err.to_string(),
            "temporarily unavailable: config persistence queue busy — refusing mutation to avoid drift"
        );
    }

    #[test]
    fn unavailable_without_reason_uses_bounded_fallback() {
        for message in ["", " \t\n"] {
            let err = CliError::from(Status::unavailable(message));
            assert!(matches!(err, CliError::Rpc(_)));
            assert_eq!(err.to_string(), "temporarily unavailable");
        }
    }

    #[test]
    fn unimplemented_without_reason_uses_bounded_fallback() {
        for message in ["", " \t\n"] {
            let err = CliError::from(Status::unimplemented(message));
            assert!(matches!(err, CliError::Rpc(_)));
            assert_eq!(err.to_string(), "not supported by this daemon");
        }
    }

    #[test]
    fn unimplemented_keeps_a_server_reason() {
        let err = CliError::from(Status::unimplemented("PrepareRestart is unavailable"));
        assert_eq!(
            err.to_string(),
            "not supported by this daemon: PrepareRestart is unavailable"
        );
    }

    #[test]
    fn not_found_gets_friendly_prefix_and_keeps_message() {
        let err = CliError::from(Status::not_found("no IP-VRF named \"blue\""));
        assert!(matches!(err, CliError::Rpc(_)));
        assert_eq!(err.to_string(), "not found: no IP-VRF named \"blue\"");
    }

    #[test]
    fn invalid_argument_gets_short_prefix_not_tonic_sentence() {
        let err = CliError::from(Status::invalid_argument("prefix length 33 exceeds 32"));
        assert!(matches!(err, CliError::Rpc(_)));
        assert_eq!(
            err.to_string(),
            "invalid argument: prefix length 33 exceeds 32"
        );
    }

    #[test]
    fn failed_precondition_gets_short_prefix_not_tonic_sentence() {
        // The live 0.50.0 capture: tonic rendered this code as "The system
        // is not in a state required for the operation's execution: ...".
        let err = CliError::from(Status::failed_precondition(
            "config persistence failed: failed to write /var/lib/rustbgpd/config.toml: No such file or directory (os error 2)",
        ));
        assert!(matches!(err, CliError::Rpc(_)));
        assert_eq!(
            err.to_string(),
            "precondition failed: config persistence failed: failed to write /var/lib/rustbgpd/config.toml: No such file or directory (os error 2)"
        );
    }

    /// Load-bearing: deleting the errno check drops the hint; ENOENT above
    /// shows it stays specific to EACCES and EROFS.
    #[test]
    fn unwritable_persistence_path_adds_one_ownership_hint() {
        let hint = "\n  hint: the daemon replaces that file, so its user must be able to write \
                    the directory, not only the file; keep it in a directory of its own that \
                    this user owns, or, if systemd makes the directory read-only, add it to the \
                    unit's ReadWritePaths=";
        let named = "config persistence failed: failed to write /etc/rustbgpd/config.toml: \
                     Permission denied (os error 13); the file is replaced through a rename, so \
                     uid 999 (gid 999) must be able to write its directory /etc/rustbgpd, not only \
                     the file: run `sudo chown 999:999 '/etc/rustbgpd'`";
        assert_eq!(
            CliError::from(Status::failed_precondition(named)).to_string(),
            format!("precondition failed: {named}")
        );
        for (status, expected) in [
            (
                Status::failed_precondition(
                    "config persistence failed: failed to write /etc/rustbgpd/config.toml: Permission denied (os error 13)",
                ),
                "precondition failed: config persistence failed: failed to write /etc/rustbgpd/config.toml: Permission denied (os error 13)",
            ),
            (
                Status::internal(
                    "config persistence commit failed: Read-only file system (os error 30)",
                ),
                "daemon error: config persistence commit failed: Read-only file system (os error 30)",
            ),
        ] {
            let rendered = CliError::from(status).to_string();
            assert_eq!(rendered, format!("{expected}{hint}"));
            assert_eq!(rendered.matches("hint:").count(), 1);
        }
    }

    /// Load-bearing: keying the write hint on the errno alone sends a read
    /// failure to `ReadWritePaths=`, which cannot fix it.
    #[test]
    fn unreadable_path_gets_the_neutral_access_hint() {
        let rendered = CliError::from(Status::failed_precondition(
            "failed to read /etc/rustbgpd/policy.rpol: Permission denied (os error 13)",
        ))
        .to_string();
        assert_eq!(
            rendered,
            "precondition failed: failed to read /etc/rustbgpd/policy.rpol: Permission denied (os error 13)\n  \
             hint: the daemon's user cannot access that path; check its ownership \
             and mode, and the systemd unit's filesystem protections"
        );
    }

    #[test]
    fn permission_denied_keeps_server_message_and_adds_config_hint() {
        let err = CliError::from(Status::permission_denied("token lacks write scope"));
        assert_eq!(
            err.to_string(),
            "permission denied: token lacks write scope\n  \
             hint: gRPC authorization is [security.grpc] daemon config; changes need a \
             daemon restart, not a reload — see docs/reference/configuration.md"
        );
    }

    #[test]
    fn already_exists_gets_short_prefix_not_tonic_sentence() {
        let err = CliError::from(Status::already_exists(
            "neighbor 10.0.0.2 already configured",
        ));
        assert!(matches!(err, CliError::Rpc(_)));
        assert_eq!(
            err.to_string(),
            "already exists: neighbor 10.0.0.2 already configured"
        );
    }

    #[test]
    fn resource_exhausted_preserves_path_id_hint() {
        let err = CliError::from(Status::resource_exhausted(
            "import-policy explain has more than 4096 paths; specify --path-id",
        ));
        assert_eq!(
            err.to_string(),
            "resource exhausted: import-policy explain has more than 4096 paths; specify --path-id"
        );
    }

    #[test]
    fn internal_falls_back_to_daemon_error_prefix() {
        let err = CliError::from(Status::internal("route processor panicked"));
        assert_eq!(err.to_string(), "daemon error: route processor panicked");
    }

    #[test]
    fn oversized_effective_config_names_the_document_and_envelope_limit() {
        let limit = crate::connection::EFFECTIVE_CONFIG_MAX_DECODE_BYTES;
        let message = CliError::from(Status::out_of_range(format!(
            "Error, decoded message length too large: found {} bytes, the limit is: {limit} bytes",
            limit + 1
        )))
        .to_string();
        assert!(
            message.contains("384 MiB") && message.contains("6 bytes"),
            "{message}"
        );
    }

    #[test]
    fn decoded_reply_over_the_ceiling_names_the_limit_and_narrowing() {
        let err = CliError::from(Status::out_of_range(
            "Error, decoded message length too large: found 67108865 bytes, the limit is: \
             67108864 bytes",
        ));
        assert_eq!(
            err.to_string(),
            "the daemon reply exceeds the 64 MiB limit; narrow the request with a filter or \
             --limit where the command has one"
        );
    }
}
