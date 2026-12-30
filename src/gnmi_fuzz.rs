//! Entry point of the `gnmi_rpc` fuzz target into the daemon's OpenConfig
//! `gnmi_set_bridge` and candidate-config validation pipeline.
//!
//! Keeps `rustbgpd` free of `prost`, `tonic`, and `rustbgpd-api/fuzz-support`
//! dependencies so `cargo check -p rustbgpd --all-features --lib` stays green.

use std::sync::{Arc, Mutex};

use rustbgpd_api::server::{
    GnmiSetCommitAction, GnmiSetError, GnmiSetFn, GnmiSetOutcome, GnmiSetTransaction,
};

use crate::config::{
    Config, classify_config_transaction_v1, diff_config, raw_config_document_bounded,
};
use crate::gnmi_set_bridge;

const BASELINE_CONFIG_TOML: &str = r#"
[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd"

[global.telemetry]
log_format = "json"

[peer_groups.transit]
hold_time = 90

[[neighbors]]
address = "192.0.2.10"
remote_asn = 65002
peer_group = "transit"
description = "peer-one"

[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
peer_group = "transit"
"#;

/// Stateful in-memory config and confirmed-commit handle used by `gnmi_rpc`.
#[derive(Clone)]
pub struct InMemorySetState {
    inner: Arc<Mutex<StateInner>>,
}

struct StateInner {
    config: Config,
    pending_confirm: Option<(String, Config)>,
}

impl InMemorySetState {
    /// Initialize from the fixed baseline configuration.
    ///
    /// # Panics
    /// Only if the compiled-in baseline configuration fails to load.
    #[must_use]
    pub fn baseline() -> Self {
        static BASELINE: std::sync::OnceLock<Config> = std::sync::OnceLock::new();
        let config = BASELINE
            .get_or_init(|| {
                Config::load_toml_with_diagnostics(BASELINE_CONFIG_TOML, "gnmi-baseline.toml")
                    .expect("baseline gNMI fuzz config must load")
            })
            .clone();
        Self {
            inner: Arc::new(Mutex::new(StateInner {
                config,
                pending_confirm: None,
            })),
        }
    }

    /// Snapshot the current canonical TOML and pending confirm ID.
    ///
    /// # Panics
    /// If the lock is poisoned or an accepted config fails to serialize.
    #[must_use]
    pub fn snapshot(&self) -> (String, Option<String>) {
        let guard = self.inner.lock().expect("state lock");
        let mut clone = guard.config.clone();
        let toml = raw_config_document_bounded(&mut clone).expect("accepted config must serialize");
        let pending = guard.pending_confirm.as_ref().map(|(id, _)| id.clone());
        (toml, pending)
    }

    /// Verify that the currently committed TOML reloads cleanly.
    ///
    /// # Panics
    /// If the committed state cannot reload through `Config::load_toml_with_diagnostics`.
    pub fn assert_reloads(&self) {
        let (toml, _) = self.snapshot();
        Config::load_toml_with_diagnostics(&toml, "gnmi-committed.toml")
            .expect("committed gNMI Set state must reload cleanly");
    }

    /// Build a `GnmiSetFn` hook backed by this in-memory state.
    #[must_use]
    pub fn set_handler(&self) -> GnmiSetFn {
        let inner = Arc::clone(&self.inner);
        Arc::new(move |tx, _ctx| {
            let inner = Arc::clone(&inner);
            Box::pin(async move {
                let mut guard = inner.lock().expect("state lock");
                apply_in_memory(&mut guard, &tx)
            })
        })
    }
}

fn apply_in_memory(
    state: &mut StateInner,
    transaction: &GnmiSetTransaction,
) -> Result<GnmiSetOutcome, GnmiSetError> {
    let mut next_config = state.config.clone();
    let mut next_pending = state.pending_confirm.clone();

    match &transaction.commit_action {
        Some(GnmiSetCommitAction::Confirm { confirm_id }) => match &next_pending {
            Some((id, _)) if id == confirm_id => {
                next_pending = None;
            }
            _ => {
                return Err(GnmiSetError::FailedPrecondition(
                    "no matching pending confirmed commit to confirm".to_string(),
                ));
            }
        },
        Some(GnmiSetCommitAction::Cancel { confirm_id }) => match next_pending.take() {
            Some((id, prior)) if id == *confirm_id => {
                next_config = prior;
            }
            _ => {
                return Err(GnmiSetError::FailedPrecondition(
                    "no matching pending confirmed commit to cancel".to_string(),
                ));
            }
        },
        Some(GnmiSetCommitAction::SetRollbackDuration { confirm_id, .. }) => match &next_pending {
            Some((id, _)) if id == confirm_id => {}
            _ => {
                return Err(GnmiSetError::FailedPrecondition(
                    "no matching pending confirmed commit for rollback duration".to_string(),
                ));
            }
        },
        Some(GnmiSetCommitAction::Commit { confirm_id, .. }) => {
            if next_pending.is_some() {
                return Err(GnmiSetError::FailedPrecondition(
                    "confirmed commit already pending".to_string(),
                ));
            }
            let prior = next_config.clone();
            next_config = gnmi_set_bridge::apply_transaction_to_config(next_config, transaction)?;
            next_pending = Some((confirm_id.clone(), prior));
        }
        None => {
            next_config = gnmi_set_bridge::apply_transaction_to_config(next_config, transaction)?;
        }
    }

    let raw = raw_config_document_bounded(&mut next_config)
        .map_err(|err| GnmiSetError::InvalidArgument(format!("serialize candidate: {err}")))?;
    let loaded = Config::load_toml_with_diagnostics(&raw, "gnmi-candidate.toml")
        .map_err(|err| GnmiSetError::InvalidArgument(format!("invalid candidate config: {err}")))?;
    let diff = diff_config(&state.config, &loaded);
    let classification = classify_config_transaction_v1(&diff);
    if !classification.is_committable() {
        return Err(GnmiSetError::FailedPrecondition(
            "candidate config change requires restart".to_string(),
        ));
    }

    state.config = loaded;
    state.pending_confirm = next_pending;
    Ok(GnmiSetOutcome::default())
}
