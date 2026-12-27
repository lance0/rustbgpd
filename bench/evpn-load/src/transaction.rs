//! Commit generation B's export policy, then let the daemon undo it.

use super::{Args, Duration, Instant};
use anyhow::{Context, ensure};
use serde_json::Value;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

const CONFIRM_SECS: u64 = 10;
// Bound each whole step, including CLI startup, RPC waits and status polling.
const STEP_CAP: Duration = Duration::from_secs(60);
// The confirmation time plus the undo, which syncs files, and polling.
const EXPIRED_CAP: Duration = Duration::from_secs(CONFIRM_SECS + 10);

async fn config(
    args: &Args,
    action: &str,
    params: &[&str],
    expected_exit: i32,
) -> anyhow::Result<Value> {
    let rbgp = args.rbgp.as_ref().context("transaction needs --rbgp")?;
    let live = args
        .config_live
        .as_ref()
        .context("transaction needs --config-live")?;
    let socket = std::path::absolute(live)?.with_file_name("grpc.sock");
    let output = Command::new(rbgp)
        .arg("-s")
        .arg(format!("unix://{}", socket.display()))
        .args(["-j", "config", action])
        .args(params)
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        output.status.code() == Some(expected_exit),
        "rbgp config {action}: {}; stderr={:?} stdout={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim(),
        String::from_utf8_lossy(&output.stdout).trim(),
    );
    serde_json::from_slice(&output.stdout)
        .map_err(|err| anyhow::anyhow!("rbgp config {action}: invalid JSON: {err}"))
}

fn confirmation<'a>(receipt: &'a Value, id: &str) -> anyhow::Result<&'a str> {
    let window = &receipt["confirmation"];
    ensure!(
        window["confirm_id"] == id && window["timeout_seconds"] == CONFIRM_SECS,
        "expected {CONFIRM_SECS}s confirmation for {id}, got {window}"
    );
    window["status"]
        .as_str()
        .context("missing confirmation status")
}

/// Returns the time just after the apply, so the undo can be timed.
pub(super) async fn begin(args: &Args, epoch: u32) -> anyhow::Result<Instant> {
    timeout(STEP_CAP, async {
        // The SIGHUP file also changes every neighbor description. The
        // transaction planner rejects mixing that with a policy definition.
        let candidate = args
            .config_gens
            .first()
            .context("missing generation B")?
            .with_extension("policy.toml");
        let path = candidate.to_str().context("invalid generation B path")?;
        // Plan exits 2 for committable, 0 for a no-op. Never accept the latter.
        let plan = config(args, "plan", &[path], 2).await?;
        ensure!(
            plan["status"] == "committable",
            "epoch {epoch}: expected committable plan, got {plan}"
        );
        let id = format!("evpn-{epoch}");
        let applied = config(
            args,
            "apply",
            &[
                path,
                "--expected-runtime-snapshot-token",
                plan["runtime_snapshot_token"]
                    .as_str()
                    .context("missing runtime snapshot token")?,
                "--plan-token",
                plan["plan_token"].as_str().context("missing plan token")?,
                "--confirm-id",
                &id,
                "--confirm-timeout",
                &CONFIRM_SECS.to_string(),
            ],
            0,
        )
        .await?;
        ensure!(
            applied["status"] == "committable" && confirmation(&applied, &id)? == "pending",
            "{id}: expected pending apply, got {applied}"
        );
        // The daemon starts the timer just before it answers.
        let started = Instant::now();
        let status = config(args, "status", &[], 0).await?;
        ensure!(
            confirmation(&status, &id)? == "pending",
            "{id}: expected pending transaction, got {status}"
        );
        Ok(started)
    })
    .await
    .with_context(|| format!("epoch {epoch}: confirm apply exceeded {STEP_CAP:?}"))?
}

pub(super) async fn expired(args: &Args, epoch: u32, started: Instant) -> anyhow::Result<()> {
    timeout(STEP_CAP, async {
        let id = format!("evpn-{epoch}");
        loop {
            let status = config(args, "status", &[], 0).await?;
            match confirmation(&status, &id)? {
                "pending" => sleep(Duration::from_millis(500)).await,
                "auto_reverted" => break,
                _ => anyhow::bail!("{id}: expected auto_reverted, got {status}"),
            }
        }
        // The analyzer applies the upper limit again to the `expired` step,
        // which ends only after the checks below and every table's check.
        let took = started.elapsed();
        ensure!(
            took >= Duration::from_secs(CONFIRM_SECS - 1) && took <= EXPIRED_CAP,
            "{id}: undone after {took:?}, expected {CONFIRM_SECS}s"
        );
        // Compare both files with runtime: disk and runtime agreeing on B
        // would otherwise pass. Rollback may rewrite the TOML formatting.
        let permit = args.config_gens.get(1).context("missing generation A")?;
        let live = args
            .config_live
            .as_ref()
            .context("transaction needs --config-live")?;
        for path in [permit, live] {
            let path = path.to_str().context("invalid config path")?;
            let diff = config(args, "diff", &[path], 0).await?;
            ensure!(
                diff["has_any_changes"].as_bool() == Some(false),
                "{id}: config drift against {path}: {diff}"
            );
        }
        Ok(())
    })
    .await
    .with_context(|| format!("epoch {epoch}: auto-revert verification exceeded {STEP_CAP:?}"))?
}
