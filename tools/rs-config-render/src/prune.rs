//! Opt-in retention for activation generations.
//!
//! Generations are content-addressed and immutable; the activation path never
//! removes one. `prune` is a separate operator-run command: it plans under the
//! host lock and the activation state lock, defaults to a dry run, and refuses
//! outright while a host fence exists, so it can never remove the forensic
//! state an exit 5 leaves behind. The host lock is the one every fence write
//! happens under and is held until the removals are done, so no fence can
//! appear between the check and the last removal.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::SystemTime;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::ixp_manager_host::{self, Binding};
use crate::{Exit, activation, ixp_manager_lifecycle};

const GENERATIONS: &str = "generations";
const RECEIPT: &str = "render-receipt.json";
const ACTIVATION_RECEIPT: &str = "activation-receipt.json";
const GENERATIONS_UNREADABLE: &str =
    "generations/ is unreadable; fix its permissions or restore it from backup";
const RECEIPT_UNREADABLE: &str =
    "activation-receipt.json is unreadable; restore or remove it before pruning";
const JOURNAL_UNREADABLE: &str = "ixp-manager-lifecycle.json is unreadable; check status and follow the manual-recovery runbook for any owed IXP Manager lock, then resolve or remove it before pruning";

#[derive(Debug)]
pub struct Options<'a> {
    pub state_dir: &'a Path,
    /// Most recent generations retained regardless of references.
    pub keep: usize,
    /// Remove the planned generations; otherwise report only.
    pub apply: bool,
    pub binding: &'a Binding,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Refused(&'static str),
}

impl Error {
    pub const fn exit_code(&self) -> Exit {
        match self {
            Self::Refused(_) => Exit::Refused,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for Error {}

/// One retained generation and every rule that retains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub digest: String,
    pub reasons: Vec<&'static str>,
}

/// The plan; newest generation first within each list.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub kept: Vec<Kept>,
    /// Removed by `--apply`; otherwise what `--apply` would remove.
    pub removed: Vec<String>,
    /// `--apply` removals that failed, with the I/O error text. Non-empty
    /// means the state directory needs attention and the run exits nonzero.
    pub failed: Vec<(String, String)>,
}

impl std::fmt::Display for Plan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for kept in &self.kept {
            writeln!(formatter, "keep {} {}", kept.digest, kept.reasons.join(","))?;
        }
        for digest in &self.removed {
            writeln!(formatter, "remove {digest}")?;
        }
        Ok(())
    }
}

fn generation_digest(target: &str) -> Option<&str> {
    target
        .strip_prefix("generations/")
        .filter(|digest| activation::valid_digest(digest))
}

fn receipt_sha256(generation: &Path) -> Option<String> {
    let bytes = crate::activation::read_state_file(&generation.join(RECEIPT)).ok()?;
    Some(
        Sha256::digest(bytes)
            .iter()
            .fold(String::with_capacity(64), |mut output, byte| {
                use std::fmt::Write as _;
                write!(output, "{byte:02x}").expect("String writes cannot fail");
                output
            }),
    )
}

/// Plan and, with `apply`, remove generations that no retention rule keeps.
///
/// Retained: the `current` target, the last activation receipt's candidate and
/// previous generation, the generation a pending lifecycle journal names, and
/// the `keep` most recently published generations.
pub fn prune(options: &Options<'_>) -> Result<Plan, Error> {
    if options.state_dir != options.binding.activation_state_dir {
        return Err(Error::Refused("state directory must match host binding"));
    }
    if !options.state_dir.is_absolute() || !activation::private(options.state_dir, true, 0o700) {
        return Err(Error::Refused(
            "state directory must be a pre-created absolute mode-0700 directory",
        ));
    }
    // Same order as activation: host lock, then the activation state lock.
    let _host_lock = ixp_manager_host::host_lock(&options.binding.host_state_dir).map_err(
        |error| match error {
            ixp_manager_host::Error::Refused(reason) => Error::Refused(reason),
            ixp_manager_host::Error::RecoveryRequired => Error::Refused(
                "cannot lock ixp-manager-host.lock; check host-state directory permissions",
            ),
        },
    )?;
    if ixp_manager_host::fence_present(&options.binding.host_state_dir) {
        return Err(Error::Refused(
            "ixp-manager-host-fence.json exists; resolve it with recover or remove it by hand before pruning (retained state is forensic)",
        ));
    }
    let _lock = activation::state_lock(options.state_dir).map_err(|error| match error {
        activation::Error::Refused(reason) | activation::Error::CurrentInvalid(reason) => {
            Error::Refused(reason)
        }
        activation::Error::RolledBack | activation::Error::RecoveryRequired => {
            Error::Refused("cannot lock activation.lock; remove it while no activation runs")
        }
    })?;
    let generations_dir = options.state_dir.join(GENERATIONS);
    match fs::symlink_metadata(&generations_dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(Error::Refused(GENERATIONS_UNREADABLE)),
    }
    let mut generations: BTreeMap<String, SystemTime> = BTreeMap::new();
    // Staging leftovers (`.<digest>.<pid>.<nanos>`): a generation copy or a
    // prune removal that failed midway. Never a generation; swept by `--apply`.
    let mut leftovers: Vec<String> = Vec::new();
    match fs::read_dir(&generations_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|_| Error::Refused(GENERATIONS_UNREADABLE))?;
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let metadata = entry
                    .metadata()
                    .map_err(|_| Error::Refused(GENERATIONS_UNREADABLE))?;
                if !metadata.file_type().is_dir() {
                    continue;
                }
                if activation::valid_digest(&name) {
                    // Publication order = directory mtime (set when the
                    // generation was staged, immediately before its rename into
                    // place); the receipt carries no timestamp to prefer.
                    generations.insert(name, metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH));
                } else if let Some(rest) = name.strip_prefix('.')
                    && let Some((digest, suffix)) = rest.split_once('.')
                    && activation::valid_digest(digest)
                    && let Some((pid, nanos)) = suffix.split_once('.')
                    && pid.bytes().all(|byte| byte.is_ascii_digit())
                    && pid.parse::<u32>().is_ok_and(|id| id != 0)
                    && nanos.bytes().all(|byte| byte.is_ascii_digit())
                    && nanos.parse::<u128>().is_ok()
                {
                    leftovers.push(name);
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Refused(GENERATIONS_UNREADABLE)),
    }
    let mut reasons: BTreeMap<&str, Vec<&'static str>> = BTreeMap::new();
    let mut retain = |digest: &str, reason: &'static str| {
        if let Some((key, _)) = generations.get_key_value(digest) {
            reasons.entry(key.as_str()).or_default().push(reason);
        }
    };
    match fs::read_link(options.state_dir.join("current")) {
        Ok(target) => {
            let digest = target
                .to_str()
                .and_then(generation_digest)
                .ok_or(Error::Refused(
                    "current must be a relative generations/<digest> symlink; re-point current",
                ))?;
            if !generations.contains_key(digest) {
                return Err(Error::Refused(
                    "current target is not a published generation under generations/; re-point current",
                ));
            }
            if !activation::verify_candidate(&generations_dir.join(digest), options.binding)
                .is_ok_and(|verified| verified.digest == digest)
            {
                return Err(Error::Refused(
                    "current generation failed verification; check status, then restore it or re-point current before pruning",
                ));
            }
            retain(digest, "current");
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(Error::Refused(
                "current generation symlink is unreadable; re-point current",
            ));
        }
    }
    match crate::activation::read_state_file(&options.state_dir.join(ACTIVATION_RECEIPT)) {
        Ok(bytes) => {
            let receipt: Value =
                serde_json::from_slice(&bytes).map_err(|_| Error::Refused(RECEIPT_UNREADABLE))?;
            let candidate = receipt["candidate_sha256"]
                .as_str()
                .filter(|digest| activation::valid_digest(digest))
                .ok_or(Error::Refused(RECEIPT_UNREADABLE))?;
            retain(candidate, "receipt");
            if let Some(previous) = receipt["previous_generation"].as_str() {
                let previous =
                    generation_digest(previous).ok_or(Error::Refused(RECEIPT_UNREADABLE))?;
                retain(previous, "predecessor");
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Refused(RECEIPT_UNREADABLE)),
    }
    let journal = ixp_manager_lifecycle::inspect_journal(options.state_dir)
        .map_err(|()| Error::Refused(JOURNAL_UNREADABLE))?;
    if let Some(journal) = &journal
        && (&journal.host != options.binding
            || journal.router_handle != options.binding.router_handle)
    {
        return Err(Error::Refused(ixp_manager_lifecycle::JOURNAL_FOREIGN));
    }
    if let Some(journal_candidate) = journal.and_then(|journal| journal.candidate_sha256) {
        let referenced: Vec<String> = generations
            .keys()
            .filter(|digest| {
                receipt_sha256(&generations_dir.join(digest)).as_deref()
                    == Some(journal_candidate.as_str())
            })
            .cloned()
            .collect();
        for digest in &referenced {
            retain(digest, "journal");
        }
    }
    let mut by_recency: Vec<(&String, &SystemTime)> = generations.iter().collect();
    by_recency.sort_by(|left, right| right.1.cmp(left.1).then_with(|| left.0.cmp(right.0)));
    for (digest, _) in by_recency.iter().take(options.keep) {
        retain(digest, "keep-N");
    }
    let mut plan = Plan::default();
    for (digest, _) in &by_recency {
        match reasons.get(digest.as_str()) {
            Some(found) => plan.kept.push(Kept {
                digest: (*digest).clone(),
                reasons: found.clone(),
            }),
            None => plan.removed.push((*digest).clone()),
        }
    }
    if options.apply {
        // Rename out of the content-addressed name first: a removal that fails
        // midway must leave a staging leftover, never a torn generation that
        // fails verification on the next activation of the same content.
        for digest in &plan.removed {
            let staging = generations_dir.join(activation::unique_name(&format!(".{digest}")));
            if let Err(error) = fs::rename(generations_dir.join(digest), &staging)
                .and_then(|()| fs::remove_dir_all(&staging))
            {
                plan.failed.push((digest.clone(), error.to_string()));
            }
        }
        for leftover in &leftovers {
            if let Err(error) = fs::remove_dir_all(generations_dir.join(leftover)) {
                plan.failed.push((leftover.clone(), error.to_string()));
            }
        }
        if (!plan.removed.is_empty() || !leftovers.is_empty())
            && fs::File::open(&generations_dir)
                .and_then(|directory| directory.sync_all())
                .is_err()
        {
            plan.failed
                .push((GENERATIONS.to_owned(), "directory sync failed".to_owned()));
        }
        plan.removed
            .retain(|digest| !plan.failed.iter().any(|(failed, _)| failed == digest));
    }
    Ok(plan)
}
