//! Library surface of the `rustbgpctl` package (the shipped binary is
//! `rbgp`). Hosts pure, transport-free tooling logic consumed by the CLI
//! and by ingestion adapters.

#![deny(unsafe_code)]
// As in the binary: no deprecated item, and no local opt-out (see the
// `connection.rs` test in the binary).
#![deny(deprecated)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

/// Write a diagnostic to stderr, ignoring a failed write. Direct-exit paths
/// must not turn a controlled exit into a panic when stderr's reader is gone.
#[macro_export]
macro_rules! report_err {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// Write formatted text to stderr without a trailing newline, ignoring a
/// failed write.
#[macro_export]
macro_rules! report_stderr {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stderr(), $($arg)*);
    }};
}

pub mod community;
pub mod extcomm;
pub mod importer;
pub mod ribdiff;
pub mod ribdiff_snapshot;
pub mod ribsnap;
pub mod ribsnap_bmp;
