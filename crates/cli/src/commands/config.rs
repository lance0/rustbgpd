use crate::connection::{
    CONFIG_TRANSACTION_RPC_TIMEOUT, Connection, EFFECTIVE_CONFIG_RPC_TIMEOUT, LocalProcess,
    TlsOptions, config_transaction_rpc, mutation_budget, read_rpc, rpc_with_timeout,
};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::config_service_client::ConfigServiceClient;
use crate::proto::{
    AbortConfigTransactionRequest, AbortConfigTransactionResponse, ApplyConfigTransactionRequest,
    ConfigTransactionApplyResponse, ConfigTransactionConfirmation,
    ConfigTransactionConfirmationStatus, ConfigTransactionPlanResponse,
    ConfigTransactionPlanStatus, ConfigTransactionStatusResponse, ConfirmConfigTransactionRequest,
    ConfirmConfigTransactionResponse, DiffRuntimeConfigRequest, DiffRuntimeConfigResponse,
    GetConfigTransactionStatusRequest, GetEffectiveConfigRequest, GetLastSighupReloadRequest,
    GetLastSighupReloadResponse, ListConfigHistoryRequest, ListConfigHistoryResponse,
    PlanConfigTransactionRequest, RollbackConfigTransactionRequest, SighupReloadConvergence,
    SighupReloadRecord, StreamApplyConfigMetadata, StreamApplyConfigTransactionRequest,
    StreamPlanConfigEnd, StreamPlanConfigMetadata, StreamPlanConfigTransactionRequest,
    UpdateGroupImpactPlan,
};
use prost::Message;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};
use std::time::Duration;

// Client-side copies of the daemon's confirmed-transaction bounds. The CLI
// cannot depend on `rustbgpd-api` at runtime (it would pull the server and RIB
// crates into the binary), so a test pins these to the daemon's definitions.
const MAX_CONFIRM_ID_CHARS: usize = 128;
const MAX_CONFIRM_TIMEOUT_SECONDS: u32 = 86_400;
const MAX_UNARY_CONFIG_REQUEST_BYTES: usize = 4_194_304;
const STREAM_CONFIG_FRAME_VERSION: u32 = 1;
const STREAM_CONFIG_CHUNK_BYTES: usize = 1024 * 1024;
#[cfg(test)]
static PLAN_FRAME_POLLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static APPLY_FRAME_POLLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
const LAZY_PULL_PROOF_MARKER: &str = "LAZY_PULL_PROOF";

pub struct ApplyOptions<'a> {
    pub from_file: &'a str,
    pub expected_runtime_snapshot_token: &'a str,
    pub plan_token: Option<&'a str>,
    pub client_request_id: Option<&'a str>,
    pub comment: Option<&'a str>,
    pub confirm_id: Option<&'a str>,
    pub confirm_timeout_seconds: Option<u32>,
}

pub struct RollbackOptions<'a> {
    pub index: u32,
    pub expected_runtime_snapshot_token: Option<&'a str>,
    pub client_request_id: Option<&'a str>,
    pub comment: Option<&'a str>,
    pub confirm_id: Option<&'a str>,
    pub confirm_timeout_seconds: Option<u32>,
}

/// Exit code for `config diff`, following diff(1) like `rbgp diff
/// advertised`: 0 when the candidate matches the runtime config, 1 when
/// changes are present. Its errors exit 2 (`error_exit_code` in `main.rs`).
pub fn diff_exit_code(has_changes: bool) -> i32 {
    i32::from(has_changes)
}

/// `config plan` keeps terraform's detailed code for a committable plan.
const PLAN_EXIT_CHANGES: i32 = 2;

/// Detailed exit code for a `config plan`, `apply`, or `rollback` receipt
/// the daemon rejected. The receipt is still printed in full.
const EXIT_REJECTED: i32 = 3;

/// Maps a transaction receipt status to its detailed exit code: 0 noop,
/// `committable` for a committable plan (2), a committable `config diff
/// --history` preview (1) or a committed apply/rollback (0),
/// and [`EXIT_REJECTED`] rejected. An unrecognized status fails closed.
fn transaction_exit_code(status: i32, committable: i32) -> Result<i32, CliError> {
    match ConfigTransactionPlanStatus::try_from(status) {
        Ok(ConfigTransactionPlanStatus::Noop) => Ok(0),
        Ok(ConfigTransactionPlanStatus::Committable) => Ok(committable),
        Ok(ConfigTransactionPlanStatus::Rejected) => Ok(EXIT_REJECTED),
        Ok(ConfigTransactionPlanStatus::Unspecified) | Err(_) => Err(CliError::Argument(format!(
            "daemon returned an invalid config transaction status {status}"
        ))),
    }
}

/// Returns whether the candidate differs from the runtime config, for the
/// 0 (no changes) / 1 (changes present) exit-code contract.
pub async fn diff(connection: Connection, from_file: &str, json: bool) -> Result<bool, CliError> {
    let candidate_toml = read_candidate_toml(from_file)?;
    let request = DiffRuntimeConfigRequest { candidate_toml };
    preflight_config_request(&request, from_file)?;
    let mut client = connection.config_listing_client();
    let resp = rpc_with_timeout(
        "DiffRuntimeConfig",
        mutation_budget(CONFIG_TRANSACTION_RPC_TIMEOUT),
        client.diff_runtime_config(request),
    )
    .await?
    .into_inner();

    if json {
        output::print_serialized_json_line(&resp.diff_json)?;
    } else {
        output::print_text(&resp.human_text)?;
    }
    Ok(resp.has_any_changes)
}

/// Preview retained rollback intent through a read-only method. No fallback to
/// RollbackConfigTransaction: older daemons must fail safely as UNIMPLEMENTED.
pub async fn preview_rollback(
    connection: Connection,
    index: u32,
    json: bool,
    connection_options: &str,
) -> Result<i32, CliError> {
    let mut client = connection.config_listing_client();
    let response = rpc_with_timeout(
        "PreviewConfigRollback",
        mutation_budget(CONFIG_TRANSACTION_RPC_TIMEOUT),
        client.preview_config_rollback(crate::proto::PreviewConfigRollbackRequest { index }),
    )
    .await?
    .into_inner();
    if json {
        print_json(plan_to_json(&response, None))?;
    } else {
        // What `config diff FILE` prints; the plan repeats it in its own words
        // and adds something only when the rollback would be refused.
        let diff = response.diff.as_ref().map_or("", |diff| &diff.human_text);
        output::print_text(diff)?;
        if diff.is_empty() || status_label(response.status) != "committable" {
            print_plan_human(&response)?;
        } else {
            if let Some(line) = update_group_line(response.update_group_impact.as_ref()) {
                outln!("{line}")?;
            }
            // The daemon refuses a rollback during a confirmed change. Without
            // an answer the hint stays: the preview itself succeeded.
            let status = read_rpc(
                "GetConfigTransactionStatus",
                client.get_config_transaction_status(GetConfigTransactionStatusRequest {}),
            )
            .await
            .ok()
            .and_then(|status| status.into_inner().confirmation);
            match confirm_window_footer(status.as_ref(), connection_options) {
                Some(footer) => outln!(
                    "next: no rollback is accepted while a confirmed change is pending; {footer}"
                )?,
                None => outln!("next: rbgp{connection_options} config rollback {index}")?,
            }
        }
    }
    transaction_exit_code(response.status, diff_exit_code(true))
}

/// Returns the plan's exit code: 0 noop, 2 committable, 3 rejected.
pub async fn plan(
    connection: Connection,
    connection_options: &str,
    from_file: &str,
    expected_runtime_snapshot_token: Option<&str>,
    json: bool,
) -> Result<i32, CliError> {
    let candidate_toml = Arc::new(read_candidate_toml(from_file)?);
    let mut client = connection.config_listing_client();
    let streamed = rpc_with_timeout(
        "StreamPlanConfigTransaction",
        mutation_budget(CONFIG_TRANSACTION_RPC_TIMEOUT),
        client.stream_plan_config_transaction(PlanFrameStream::new(
            Arc::clone(&candidate_toml),
            expected_runtime_snapshot_token,
        )),
    )
    .await;
    let (resp, plan_token) = match streamed {
        Ok(response) => {
            let response = response.into_inner();
            let plan = response.plan.ok_or_else(|| {
                CliError::Argument("daemon returned streamed plan without a plan".to_string())
            })?;
            (plan, response.plan_token)
        }
        Err(status) if exact_missing_method(&status) => {
            let request = PlanConfigTransactionRequest {
                candidate_toml: candidate_toml.to_string(),
                expected_runtime_snapshot_token: expected_runtime_snapshot_token
                    .unwrap_or_default()
                    .to_string(),
            };
            preflight_config_request(&request, from_file)?;
            (
                rpc_with_timeout(
                    "PlanConfigTransaction",
                    mutation_budget(CONFIG_TRANSACTION_RPC_TIMEOUT),
                    client.plan_config_transaction(request),
                )
                .await?
                .into_inner(),
                None,
            )
        }
        Err(status) => return Err(status.into()),
    };

    if json {
        print_json(plan_to_json(&resp, plan_token.as_deref()))?;
    } else {
        print_plan_human(&resp)?;
        if let Some(line) =
            next_apply_line(&resp, plan_token.as_deref(), connection_options, from_file)
        {
            if is_live_config(&connection, from_file) {
                outln!("{}", live_file_note(connection_options, from_file))?;
            } else {
                outln!("{line}")?;
            }
        }
    }
    transaction_exit_code(resp.status, PLAN_EXIT_CHANGES)
}

/// Whether `from_file` is the config file of the connected local daemon.
fn is_live_config(connection: &Connection, from_file: &str) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let identity = |metadata: std::fs::Metadata| (metadata.dev(), metadata.ino());
    let candidate = std::fs::metadata(from_file).map(identity);
    let live = super::doctor::open_local_config(connection)
        .and_then(|(_, file)| file.metadata().ok())
        .map(identity);
    live.is_some() && candidate.ok() == live
}

/// `config apply` never writes over an edit that the daemon has not read, and
/// here the candidate is that edit.
fn live_file_note(connection_options: &str, from_file: &str) -> String {
    format!(
        "note: {from_file} is the daemon's own config file, so `config apply` refuses it as \
         changed on disk; a reload applies this edit\n\
         next: rbgp{connection_options} reload"
    )
}

/// The first change through the daemon replaces a config file that a person
/// wrote. The daemon starts its own files with a header.
pub(crate) struct FirstRewrite {
    connection: Connection,
}

impl FirstRewrite {
    /// `None` when the daemon wrote the file, or this user cannot read it.
    pub(crate) fn before(connection: &Connection) -> Option<Self> {
        let (_, file) = super::doctor::open_local_config(connection)?;
        (!is_daemon_written(&file).ok()?).then(|| Self {
            connection: connection.clone(),
        })
    }

    pub(crate) fn report(self) {
        if let Some((path, file)) = super::doctor::open_local_config(&self.connection)
            // The new file is owner-only, so a reader of the old one can be
            // locked out by the change itself.
            && is_daemon_written(&file)
                .unwrap_or_else(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
        {
            rustbgpctl::report_err!("{}", first_rewrite_note(&path));
        }
    }
}

fn first_rewrite_note(path: &std::path::Path) -> String {
    format!(
        "note: the daemon now writes {}: the comments and layout of your file are gone, and its \
         mode is 0600; keep an annotated copy elsewhere",
        path.display()
    )
}

fn is_daemon_written(file: &std::fs::File) -> std::io::Result<bool> {
    use std::io::Read as _;
    const HEADER: &[u8] = b"# This file is maintained by rustbgpd.";
    let mut start = Vec::new();
    // Opening a FIFO waits for a writer.
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    std::fs::File::open(super::doctor::descriptor_path(file))?
        .take(HEADER.len() as u64)
        .read_to_end(&mut start)?;
    Ok(start == HEADER)
}

/// The command that applies this plan, ready to copy. With the plan token it
/// applies only the file contents that were planned; a daemon without streamed
/// plans gives none.
fn next_apply_line(
    resp: &ConfigTransactionPlanResponse,
    plan_token: Option<&str>,
    connection_options: &str,
    from_file: &str,
) -> Option<String> {
    let committable = resp.status == ConfigTransactionPlanStatus::Committable as i32;
    committable.then(|| {
        let plan_token = plan_token.map_or_else(String::new, |token| {
            format!(" --plan-token {}", shell_word(token))
        });
        format!(
            "next: rbgp{connection_options} config apply {} --expected-runtime-snapshot-token {}{plan_token}",
            shell_word(from_file),
            resp.runtime_snapshot_token
        )
    })
}

/// The options that reach the same daemon again, each after a space. `addr` is
/// `None` where `rbgp` finds the daemon without it. Names files, never what
/// they hold.
pub(crate) fn connection_options(
    addr: Option<&str>,
    token_file: Option<&str>,
    tls: &TlsOptions,
) -> String {
    let path = |path: &Option<PathBuf>| path.as_ref().map(|path| path.display().to_string());
    [
        ("-s", addr.map(str::to_owned)),
        ("--token-file", token_file.map(str::to_owned)),
        ("--tls-ca", path(&tls.tls_ca)),
        ("--tls-cert", path(&tls.tls_cert)),
        ("--tls-key", path(&tls.tls_key)),
        ("--tls-server-name", tls.tls_server_name.clone()),
    ]
    .into_iter()
    .filter_map(|(option, value)| Some(format!(" {option} {}", shell_word(&value?))))
    .collect()
}

/// `value` as one shell word that is not read as an option. Only a file name
/// can start with `-` here.
pub(crate) fn shell_word(value: &str) -> String {
    if value.starts_with('-') {
        shell_quote(&format!("./{value}"))
    } else {
        shell_quote(value)
    }
}

/// `name` as the last argument of a printed command. `--` keeps a name that
/// starts with `-` from being read as an option.
pub(crate) fn name_argument(name: &str) -> String {
    let end_of_options = if name.starts_with('-') { "-- " } else { "" };
    format!("{end_of_options}{}", shell_quote(name))
}

/// The command for one neighbor of the same daemon, for a hint to copy.
pub(crate) fn neighbor_command(connection_options: &str, selector: &str) -> String {
    format!(
        "rbgp{connection_options} neighbor {}",
        shell_quote(selector)
    )
}

pub(crate) fn shell_quote(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+,:@%=".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

/// Returns the apply's exit code: 0 committed or noop, 3 rejected.
pub async fn apply(
    connection: Connection,
    connection_options: &str,
    options: ApplyOptions<'_>,
    json: bool,
) -> Result<i32, CliError> {
    let response = apply_response(connection, options).await?;
    print_apply_response(&response, json, connection_options)?;
    transaction_exit_code(response.status, 0)
}

async fn apply_response(
    connection: Connection,
    options: ApplyOptions<'_>,
) -> Result<ConfigTransactionApplyResponse, CliError> {
    if options.expected_runtime_snapshot_token.is_empty() {
        return Err(CliError::Argument(
            "--expected-runtime-snapshot-token must not be empty".to_string(),
        ));
    }
    if matches!(options.plan_token, Some(token) if token.trim().is_empty()) {
        return Err(CliError::Argument("--plan-token must not be empty".into()));
    }
    if options.confirm_id.is_none() && options.confirm_timeout_seconds.is_some() {
        return Err(CliError::Argument(
            "--confirm-timeout requires --confirm-id".to_string(),
        ));
    }
    if let Some(confirm_id) = options.confirm_id {
        validate_confirm_id(confirm_id)?;
    }
    if matches!(
        options.confirm_timeout_seconds,
        Some(timeout_seconds) if timeout_seconds > MAX_CONFIRM_TIMEOUT_SECONDS
    ) {
        return Err(CliError::Argument(format!(
            "--confirm-timeout must be <= {MAX_CONFIRM_TIMEOUT_SECONDS}"
        )));
    }
    let candidate_toml = Arc::new(read_candidate_toml(options.from_file)?);
    let mut client = connection.config_listing_client();
    let plan_token = match options.plan_token {
        Some(token) => token.to_string(),
        None => {
            let plan = rpc_with_timeout(
                "StreamPlanConfigTransaction",
                mutation_budget(CONFIG_TRANSACTION_RPC_TIMEOUT),
                client.stream_plan_config_transaction(PlanFrameStream::new(
                    Arc::clone(&candidate_toml),
                    Some(options.expected_runtime_snapshot_token),
                )),
            )
            .await;
            match plan {
                Ok(response) => {
                    let response = response.into_inner();
                    let plan = response.plan.ok_or_else(|| {
                        CliError::Argument(
                            "daemon returned streamed plan without a plan".to_string(),
                        )
                    })?;
                    match ConfigTransactionPlanStatus::try_from(plan.status) {
                        Ok(
                            ConfigTransactionPlanStatus::Noop
                            | ConfigTransactionPlanStatus::Rejected,
                        ) => {
                            return Ok(plan_as_apply_response(plan));
                        }
                        Ok(ConfigTransactionPlanStatus::Committable) => {}
                        Ok(ConfigTransactionPlanStatus::Unspecified) | Err(_) => {
                            return Err(CliError::Argument(
                                "daemon returned an invalid streamed plan status".to_string(),
                            ));
                        }
                    }
                    response.plan_token.ok_or_else(|| {
                        CliError::Argument(
                            "daemon returned a committable streamed plan without a plan token"
                                .to_string(),
                        )
                    })?
                }
                Err(status) if exact_missing_method(&status) => {
                    return unary_apply_response(
                        &mut client,
                        apply_request(&candidate_toml, &options),
                        options.from_file,
                    )
                    .await;
                }
                Err(status) => return Err(status.into()),
            }
        }
    };
    let metadata = StreamApplyConfigMetadata {
        version: STREAM_CONFIG_FRAME_VERSION,
        plan_token,
        expected_runtime_snapshot_token: options.expected_runtime_snapshot_token.to_string(),
        client_request_id: options.client_request_id.unwrap_or_default().to_string(),
        comment: options.comment.unwrap_or_default().to_string(),
        confirm_id: options.confirm_id.unwrap_or_default().to_string(),
        confirm_timeout_seconds: options.confirm_timeout_seconds.unwrap_or_default(),
    };
    let resp = match config_transaction_rpc(
        "StreamApplyConfigTransaction",
        "`rbgp config history`",
        client.stream_apply_config_transaction(ApplyFrameStream::new(
            Arc::clone(&candidate_toml),
            metadata,
        )),
    )
    .await
    {
        Ok(response) => response.into_inner(),
        Err(status) if options.plan_token.is_none() && exact_missing_method(&status) => {
            return unary_apply_response(
                &mut client,
                apply_request(&candidate_toml, &options),
                options.from_file,
            )
            .await;
        }
        Err(status) => return Err(status.into()),
    };

    Ok(resp)
}

fn plan_as_apply_response(plan: ConfigTransactionPlanResponse) -> ConfigTransactionApplyResponse {
    ConfigTransactionApplyResponse {
        status: plan.status,
        runtime_snapshot_token: plan.runtime_snapshot_token,
        committed_sections: Vec::new(),
        human_text: plan.human_text,
        confirmation: None,
        update_group_impact: plan.update_group_impact,
    }
}

fn apply_request(
    candidate_toml: &str,
    options: &ApplyOptions<'_>,
) -> ApplyConfigTransactionRequest {
    ApplyConfigTransactionRequest {
        candidate_toml: candidate_toml.to_string(),
        expected_runtime_snapshot_token: options.expected_runtime_snapshot_token.to_string(),
        client_request_id: options.client_request_id.unwrap_or_default().to_string(),
        comment: options.comment.unwrap_or_default().to_string(),
        confirm_id: options.confirm_id.unwrap_or_default().to_string(),
        confirm_timeout_seconds: options.confirm_timeout_seconds.unwrap_or_default(),
    }
}

async fn unary_apply_response<T>(
    client: &mut ConfigServiceClient<T>,
    request: ApplyConfigTransactionRequest,
    from_file: &str,
) -> Result<ConfigTransactionApplyResponse, CliError>
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    T::Error: Into<tonic::codegen::StdError>,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    preflight_config_request(&request, from_file)?;
    Ok(config_transaction_rpc(
        "ApplyConfigTransaction",
        "`rbgp config history`",
        client.apply_config_transaction(request),
    )
    .await?
    .into_inner())
}

fn print_apply_response(
    resp: &ConfigTransactionApplyResponse,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    if json {
        print_json(apply_to_json(resp))?;
    } else {
        print_apply_human(resp)?;
        if let Some(footer) = confirm_window_footer(resp.confirmation.as_ref(), connection_options)
        {
            crate::output::print_next_step(json, &footer);
        }
    }
    Ok(())
}

fn exact_missing_method(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Unimplemented
        && status.message().is_empty()
        && status.details().is_empty()
}

struct FrameCursor {
    candidate: Arc<String>,
    offset: usize,
    digest: [u8; 32],
    stage: u8,
    #[cfg(test)]
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl FrameCursor {
    fn new(candidate: Arc<String>) -> Self {
        let digest = Sha256::digest(candidate.as_bytes()).into();
        Self {
            candidate,
            offset: 0,
            digest,
            stage: 0,
            #[cfg(test)]
            delay: None,
        }
    }

    #[cfg(test)]
    fn poll_proof_delay(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        use std::future::Future as _;

        if !self.candidate.starts_with(LAZY_PULL_PROOF_MARKER) {
            return Poll::Ready(());
        }
        let delay = self.delay.get_or_insert_with(|| {
            Box::pin(tokio::time::sleep(std::time::Duration::from_millis(1)))
        });
        match delay.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.delay = None;
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        let bytes = self.candidate.as_bytes();
        if self.offset >= bytes.len() {
            return None;
        }
        let end = self
            .offset
            .saturating_add(STREAM_CONFIG_CHUNK_BYTES)
            .min(bytes.len());
        let chunk = bytes[self.offset..end].to_vec();
        self.offset = end;
        Some(chunk)
    }

    fn end(&self) -> StreamPlanConfigEnd {
        StreamPlanConfigEnd {
            candidate_length: self.candidate.len() as u64,
            candidate_sha256: self.digest.to_vec(),
        }
    }
}

struct PlanFrameStream {
    cursor: FrameCursor,
    expected_runtime_snapshot_token: Option<String>,
}

impl PlanFrameStream {
    fn new(candidate: Arc<String>, expected_runtime_snapshot_token: Option<&str>) -> Self {
        Self {
            cursor: FrameCursor::new(candidate),
            expected_runtime_snapshot_token: expected_runtime_snapshot_token.map(str::to_string),
        }
    }
}

impl tonic::codegen::tokio_stream::Stream for PlanFrameStream {
    type Item = StreamPlanConfigTransactionRequest;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        #[cfg(test)]
        if self.cursor.poll_proof_delay(_cx).is_pending() {
            return Poll::Pending;
        }
        let frame = match self.cursor.stage {
            0 => {
                self.cursor.stage = 1;
                crate::proto::stream_plan_config_transaction_request::Frame::Metadata(
                    StreamPlanConfigMetadata {
                        version: STREAM_CONFIG_FRAME_VERSION,
                        expected_runtime_snapshot_token: self
                            .expected_runtime_snapshot_token
                            .clone(),
                    },
                )
            }
            1 => match self.cursor.next_chunk() {
                Some(chunk) => {
                    crate::proto::stream_plan_config_transaction_request::Frame::CandidateChunk(
                        chunk,
                    )
                }
                None => {
                    self.cursor.stage = 2;
                    crate::proto::stream_plan_config_transaction_request::Frame::End(
                        self.cursor.end(),
                    )
                }
            },
            _ => return Poll::Ready(None),
        };
        if self.cursor.stage == 2 {
            self.cursor.stage = 3;
        }
        #[cfg(test)]
        if self.cursor.candidate.starts_with(LAZY_PULL_PROOF_MARKER) {
            PLAN_FRAME_POLLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Poll::Ready(Some(StreamPlanConfigTransactionRequest {
            frame: Some(frame),
        }))
    }
}

struct ApplyFrameStream {
    cursor: FrameCursor,
    metadata: Option<StreamApplyConfigMetadata>,
}

impl ApplyFrameStream {
    fn new(candidate: Arc<String>, metadata: StreamApplyConfigMetadata) -> Self {
        Self {
            cursor: FrameCursor::new(candidate),
            metadata: Some(metadata),
        }
    }
}

impl tonic::codegen::tokio_stream::Stream for ApplyFrameStream {
    type Item = StreamApplyConfigTransactionRequest;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        #[cfg(test)]
        if self.cursor.poll_proof_delay(_cx).is_pending() {
            return Poll::Pending;
        }
        let frame = match self.cursor.stage {
            0 => {
                self.cursor.stage = 1;
                crate::proto::stream_apply_config_transaction_request::Frame::Metadata(
                    self.metadata.take().expect("metadata stage owns metadata"),
                )
            }
            1 => match self.cursor.next_chunk() {
                Some(chunk) => {
                    crate::proto::stream_apply_config_transaction_request::Frame::CandidateChunk(
                        chunk,
                    )
                }
                None => {
                    self.cursor.stage = 2;
                    crate::proto::stream_apply_config_transaction_request::Frame::End(
                        self.cursor.end(),
                    )
                }
            },
            _ => return Poll::Ready(None),
        };
        if self.cursor.stage == 2 {
            self.cursor.stage = 3;
        }
        #[cfg(test)]
        if self.cursor.candidate.starts_with(LAZY_PULL_PROOF_MARKER) {
            APPLY_FRAME_POLLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Poll::Ready(Some(StreamApplyConfigTransactionRequest {
            frame: Some(frame),
        }))
    }
}

/// "What next" footer for a confirmed change that is still open: it
/// auto-reverts unless the operator confirms in time. After a failed rollback
/// the daemon keeps it open and still refuses other changes.
fn confirm_window_footer(
    confirmation: Option<&ConfigTransactionConfirmation>,
    options: &str,
) -> Option<String> {
    let confirmation = confirmation?;
    if confirmation.confirm_id.is_empty() {
        return None;
    }
    let id = name_argument(&confirmation.confirm_id);
    match ConfigTransactionConfirmationStatus::try_from(confirmation.status).ok()? {
        ConfigTransactionConfirmationStatus::Pending if confirmation.deadline_unix_seconds == 0 => {
            Some(format!("still applying; check rbgp{options} config status"))
        }
        ConfigTransactionConfirmationStatus::Pending
            if std::time::UNIX_EPOCH
                .elapsed()
                .is_ok_and(|now| now.as_secs() >= confirmation.deadline_unix_seconds) =>
        {
            Some(format!(
                "the deadline has passed by the local clock; check rollback status with rbgp{options} config status"
            ))
        }
        ConfigTransactionConfirmationStatus::Pending => Some(format!(
            "keep before {}: rbgp{options} config confirm {id}\nundo now: rbgp{options} config abort {id}\nWithout confirmation the daemon rolls back automatically.",
            format_unix_utc_or_seconds(confirmation.deadline_unix_seconds)
        )),
        ConfigTransactionConfirmationStatus::AbortFailed
        | ConfigTransactionConfirmationStatus::AutoRevertFailed => {
            // Only the daemon knows whether another mutation is safe. Keep a
            // footer even without advice so history never offers rollback.
            let advice = confirmation.human_text.trim();
            Some(if advice.is_empty() {
                format!("rollback failed; check rbgp{options} config status")
            } else {
                advice.to_owned()
            })
        }
        // An ID without a state: the daemon cannot tell which config runs.
        ConfigTransactionConfirmationStatus::None => Some(
            "its outcome is unknown: restart rustbgpd to return to the config before it".to_owned(),
        ),
        _ => None,
    }
}

pub async fn confirm(connection: Connection, confirm_id: &str, json: bool) -> Result<(), CliError> {
    validate_confirm_id(confirm_id)?;
    let mut client =
        ConfigServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = config_transaction_rpc(
        "ConfirmConfigTransaction",
        "`rbgp config status`",
        client.confirm_config_transaction(ConfirmConfigTransactionRequest {
            confirm_id: confirm_id.to_string(),
        }),
    )
    .await?
    .into_inner();

    if json {
        print_json(confirm_to_json(&resp))?;
    } else {
        output::print_text(&resp.human_text)?;
        print_confirmation(resp.confirmation.as_ref(), "")?;
    }
    crate::output::print_next_step(
        json,
        "the transaction is confirmed and permanent — verify with: rbgp config status",
    );
    Ok(())
}

pub async fn abort(connection: Connection, confirm_id: &str, json: bool) -> Result<(), CliError> {
    validate_confirm_id(confirm_id)?;
    let mut client = connection.config_listing_client();
    let resp = config_transaction_rpc(
        "AbortConfigTransaction",
        "`rbgp config status`",
        client.abort_config_transaction(AbortConfigTransactionRequest {
            confirm_id: confirm_id.to_string(),
        }),
    )
    .await?
    .into_inner();

    if json {
        print_json(abort_to_json(&resp))?;
    } else {
        output::print_text(&resp.human_text)?;
        if !resp.runtime_snapshot_token.is_empty() {
            outln!("Runtime snapshot token: {}", resp.runtime_snapshot_token)?;
        }
        print_confirmation(resp.confirmation.as_ref(), &resp.runtime_snapshot_token)?;
    }
    crate::output::print_next_step(
        json,
        "the transaction was rolled back — re-plan against the new runtime_snapshot_token (rbgp config plan)",
    );
    Ok(())
}

pub async fn status(
    connection: Connection,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    let mut client = connection.config_listing_client();
    let resp = read_rpc(
        "GetConfigTransactionStatus",
        client.get_config_transaction_status(GetConfigTransactionStatusRequest {}),
    )
    .await?
    .into_inner();

    if json {
        print_json(status_to_json(&resp))?;
    } else {
        output::print_text(&resp.human_text)?;
        print_confirmation(resp.confirmation.as_ref(), "")?;
    }
    if let Some(footer) = confirm_window_footer(resp.confirmation.as_ref(), connection_options)
        && footer != resp.human_text.trim()
    {
        crate::output::print_next_step(json, &footer);
    }
    Ok(())
}

pub async fn last_reload(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        ConfigServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = read_rpc(
        "GetLastSighupReload",
        client.get_last_sighup_reload(GetLastSighupReloadRequest {}),
    )
    .await?
    .into_inner();
    if json {
        print_json(last_reload_response_to_json(&response))?;
    } else {
        output::print_text(&last_reload_human(
            response.record.as_ref(),
            response.convergence.as_ref(),
        ))?;
    }
    Ok(())
}

/// `rbgp reload` exit codes after parsing; 1 stays the generic error.
pub const RELOAD_EXIT_KNOWN_PARTIAL: i32 = 2;
pub const RELOAD_EXIT_REJECTED: i32 = 3;
/// A `complete` record makes the daemon measure RIB outbound convergence on
/// every read, so the wait polls gently.
const RELOAD_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// `CLOCK_MONOTONIC` in microseconds; the daemon stamps each reload's start
/// with the same clock (`started_monotonic_micros`).
fn monotonic_micros() -> Result<u64, CliError> {
    let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .map_err(|error| CliError::Io(error.into()))?;
    Ok(u64::try_from(now.tv_sec())
        .unwrap_or(0)
        .saturating_mul(1_000_000)
        .saturating_add(u64::try_from(now.tv_nsec() / 1_000).unwrap_or(0)))
}

/// The exit code for a settled reload record.
pub fn reload_exit_code(record: &SighupReloadRecord) -> i32 {
    match record.outcome.as_str() {
        "complete" => 0,
        "known_partial" => RELOAD_EXIT_KNOWN_PARTIAL,
        _ => RELOAD_EXIT_REJECTED,
    }
}

/// Whether the response holds a reload that started at or after `sent_at`,
/// so it read the config file after the signal was sent. A signal that
/// arrives during another reload is served by one follow-up reload, which
/// also qualifies. A record without a start stamp comes from a daemon that
/// predates it, whose reloads can never be matched.
fn reload_settled_since(
    response: &GetLastSighupReloadResponse,
    sent_at: u64,
) -> Result<bool, CliError> {
    match &response.record {
        None => Ok(false),
        Some(record) if record.started_monotonic_micros == 0 => Err(CliError::Argument(
            "this daemon does not report reload start times, so rbgp reload cannot tell its \
             reload apart; send SIGHUP and read rbgp config last-reload instead"
                .into(),
        )),
        Some(record) => Ok(record.started_monotonic_micros >= sent_at),
    }
}

/// The daemon behind the socket must still be the process that was signalled.
/// A reconnect to a new process replaces the transport's identity, and a dead
/// process has none; neither a new daemon's record nor a broken transport says
/// anything about the reload this command's signal started.
fn same_daemon(connection: &Connection, process: LocalProcess) -> Result<(), CliError> {
    match connection.local_process() {
        Some(current) if current == process => Ok(()),
        Some(_) => Err(CliError::Rpc(
            "the daemon restarted while waiting; reload outcome unknown".into(),
        )),
        None => Err(CliError::Rpc(
            "the daemon exited while waiting; reload outcome unknown".into(),
        )),
    }
}

/// `--timeout` expired. Whether SIGHUP went out decides what the operator
/// can conclude.
pub fn reload_timeout_error(timeout: Duration, signalled: bool) -> CliError {
    CliError::Rpc(if signalled {
        format!(
            "SIGHUP was sent but no reload settled within {}s; the reload may still be \
             running: check rbgp config last-reload",
            timeout.as_secs()
        )
    } else {
        format!(
            "timed out after {}s before SIGHUP was sent; nothing was signalled",
            timeout.as_secs()
        )
    })
}

fn signal_error(pid: u32, error: impl std::fmt::Display) -> CliError {
    CliError::Argument(format!(
        "cannot send SIGHUP to rustbgpd pid {pid}: {error}\n  \
         hint: run rbgp reload as the daemon's user or root"
    ))
}

/// Send SIGHUP to exactly the process behind the socket. A pidfd pins the
/// process it was opened for, so the identity check after opening it proves
/// the PID was not reused in between.
#[cfg(target_os = "linux")]
fn signal_reload(connection: &Connection, process: LocalProcess) -> Result<(), CliError> {
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
    let pid = i32::try_from(process.pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| signal_error(process.pid, "pid out of range"))?;
    match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(pidfd) => {
            same_daemon(connection, process)?;
            pidfd_send_signal(&pidfd, Signal::HUP).map_err(|e| signal_error(process.pid, e))
        }
        // Kernels before 5.3 have no pidfd_open, and older container seccomp
        // profiles answer unknown syscalls with EPERM: signal by PID after the
        // same identity check, which leaves the short PID-reuse window open.
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => kill_reload(connection, process),
        Err(error) => Err(signal_error(process.pid, error)),
    }
}

#[cfg(not(target_os = "linux"))]
fn signal_reload(connection: &Connection, process: LocalProcess) -> Result<(), CliError> {
    kill_reload(connection, process)
}

fn kill_reload(connection: &Connection, process: LocalProcess) -> Result<(), CliError> {
    same_daemon(connection, process)?;
    let pid =
        i32::try_from(process.pid).map_err(|_| signal_error(process.pid, "pid out of range"))?;
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGHUP,
    )
    .map_err(|error| signal_error(process.pid, error))
}

/// Send SIGHUP to the daemon behind the local Unix socket and wait until a
/// reload that read the config after the signal has settled. `deadline`
/// bounds the whole command, connection setup and RPCs included; `timeout`
/// is the `--timeout` it was derived from, for the message.
pub async fn reload(
    connection: Connection,
    deadline: tokio::time::Instant,
    timeout: Duration,
    json: bool,
) -> Result<i32, CliError> {
    let signalled = std::cell::Cell::new(false);
    let response = tokio::time::timeout_at(deadline, wait_for_reload(&connection, &signalled))
        .await
        .map_err(|_| reload_timeout_error(timeout, signalled.get()))??;
    let code = response.record.as_ref().map_or(1, reload_exit_code);
    if json {
        print_json(last_reload_response_to_json(&response))?;
    } else {
        output::print_text(&last_reload_human(
            response.record.as_ref(),
            response.convergence.as_ref(),
        ))?;
    }
    Ok(code)
}

async fn wait_for_reload(
    connection: &Connection,
    signalled: &std::cell::Cell<bool>,
) -> Result<GetLastSighupReloadResponse, CliError> {
    let mut client =
        ConfigServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let baseline = read_rpc(
        "GetLastSighupReload",
        client.get_last_sighup_reload(GetLastSighupReloadRequest {}),
    )
    .await?
    .into_inner();
    reload_settled_since(&baseline, u64::MAX)?;
    let Some(process) = connection.local_process() else {
        return Err(CliError::Argument(
            "rbgp reload signals the daemon process and needs its local Unix socket; for another \
             endpoint, send SIGHUP on the daemon host and read rbgp config last-reload"
                .into(),
        ));
    };
    let sent_at = monotonic_micros()?;
    signal_reload(connection, process)?;
    signalled.set(true);
    loop {
        tokio::time::sleep(RELOAD_POLL_INTERVAL).await;
        let response = read_rpc(
            "GetLastSighupReload",
            client.get_last_sighup_reload(GetLastSighupReloadRequest {}),
        )
        .await;
        same_daemon(connection, process)?;
        // The reload itself can invalidate the token used for the baseline.
        let response = response
            .map_err(|status| {
                CliError::Rpc(format!(
                    "SIGHUP was sent; reload outcome unknown: {}\n  \
                     hint: check rbgp config last-reload with the current credentials",
                    CliError::from(status)
                ))
            })?
            .into_inner();
        if reload_settled_since(&response, sent_at)? {
            return Ok(response);
        }
    }
}

fn last_reload_response_to_json(response: &GetLastSighupReloadResponse) -> serde_json::Value {
    serde_json::json!({
        "record": response.record.as_ref().map(last_reload_to_json),
        "convergence": response.convergence.as_ref().map(|convergence| serde_json::json!({
            "state": convergence.state,
            "pending_peers": convergence.pending_peers,
            "oldest_pending_seconds": convergence.oldest_pending_seconds,
        })),
    })
}

fn convergence_human(convergence: &SighupReloadConvergence) -> String {
    match convergence.state.as_str() {
        "converging" => format!(
            "Convergence: converging ({} {} with a RIB outbound resync pending, oldest {})",
            convergence.pending_peers,
            if convergence.pending_peers == 1 {
                "peer"
            } else {
                "peers"
            },
            output::format_duration(convergence.oldest_pending_seconds),
        ),
        "applied" => {
            "Convergence: applied (the RIB has not reported outbound state yet)".to_string()
        }
        "converged" => "Convergence: converged (no RIB outbound resync pending)".to_string(),
        state => format!("Convergence: {state}"),
    }
}

fn last_reload_human(
    record: Option<&SighupReloadRecord>,
    convergence: Option<&SighupReloadConvergence>,
) -> String {
    let Some(record) = record else {
        return "No SIGHUP reload has completed in this daemon process.\n".to_string();
    };
    let mut lines = vec![
        format!(
            "Last SIGHUP: {} (route: {})",
            record.outcome,
            if record.route.is_empty() {
                "before classification"
            } else {
                &record.route
            },
        ),
        format!(
            "Started: {}",
            format_unix_utc_or_seconds(record.started_unix_millis / 1000)
        ),
        format!(
            "Finished: {}",
            format_unix_utc_or_seconds(record.finished_unix_millis / 1000)
        ),
    ];
    if !record.reason_code.is_empty() {
        if record.failure_detail.is_empty() {
            lines.push(format!(
                "Reason: {} at {} {}",
                record.reason_code, record.failure_bucket, record.failure_target
            ));
        } else {
            lines.push(format!(
                "Reason: the config file did not load, so nothing changed\n{}",
                record.failure_detail.trim_end()
            ));
        }
        // The record never quotes the file, and an older daemon sends no error.
        if record.failure_bucket == "parse.preflight" {
            lines.push(
                "hint: run `rustbgpd --check` on the daemon's config file to see the line"
                    .to_string(),
            );
        }
    }
    lines.extend([
        format!(
            "Applied operations: {} ({} omitted)",
            record.applied_total, record.applied_omitted,
        ),
        format!(
            "Unapplied operations: {} ({} omitted)",
            record.unapplied_total, record.unapplied_omitted,
        ),
    ]);
    for effect in &record.applied {
        lines.push(format!("  applied {} {}", effect.bucket, effect.target));
    }
    for effect in &record.unapplied {
        lines.push(format!("  unapplied {} {}", effect.bucket, effect.target));
    }
    let next_session: Vec<&str> = (record.applied.iter())
        .filter(|effect| effect.bucket == "policy.explain.sync")
        .map(|effect| effect.target.as_str())
        .collect();
    if !next_session.is_empty() {
        lines.push(format!(
            "{}: applies at each neighbor's next session; reset a neighbor to use it now.",
            next_session.join(", ")
        ));
    }
    if !record.pending_restart_required_fields.is_empty() {
        lines.push(format!(
            "Pending restart-required fields: {}",
            record.pending_restart_required_fields.join(", ")
        ));
    }
    lines.extend(convergence.map(convergence_human));
    format!("{}\n", lines.join("\n"))
}

fn last_reload_to_json(record: &SighupReloadRecord) -> serde_json::Value {
    let effects = |effects: &[crate::proto::SighupReloadEffect]| {
        effects
            .iter()
            .map(|effect| serde_json::json!({"bucket": effect.bucket, "target": effect.target}))
            .collect::<Vec<_>>()
    };
    serde_json::json!({
        "started_unix_millis": record.started_unix_millis,
        "finished_unix_millis": record.finished_unix_millis,
        "outcome": record.outcome,
        "route": if record.route.is_empty() { None } else { Some(record.route.as_str()) },
        "reason_code": if record.reason_code.is_empty() { None } else { Some(record.reason_code.as_str()) },
        "failure_bucket": if record.failure_bucket.is_empty() { None } else { Some(record.failure_bucket.as_str()) },
        "failure_target": if record.failure_target.is_empty() { None } else { Some(record.failure_target.as_str()) },
        "failure_detail": if record.failure_detail.is_empty() { None } else { Some(record.failure_detail.as_str()) },
        "applied_count": record.applied_total,
        "applied": effects(&record.applied),
        "applied_omitted": record.applied_omitted,
        "unapplied_count": record.unapplied_total,
        "unapplied": effects(&record.unapplied),
        "unapplied_omitted": record.unapplied_omitted,
        "pending_restart_required_fields": record.pending_restart_required_fields,
    })
}

/// List bounded mixed config history: index, timestamp, content hash, provenance
/// status, and a one-line summary per retained row (never document contents).
/// Retired TOML rows are ignored and retained.
pub async fn history(
    connection: Connection,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    let mut client =
        ConfigServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = read_rpc(
        "ListConfigHistory",
        client.list_config_history(ListConfigHistoryRequest {}),
    )
    .await?
    .into_inner();

    if json {
        print_json(history_to_json(&resp))?;
    } else {
        print_history_human(&resp, connection_options)?;
    }
    Ok(())
}

/// Junos-style `rollback N`: the daemon resolves a provenance-verified v2 row
/// and routes it through the same transaction path as apply with the same
/// receipts and exit codes. Retired TOML rows are ineligible.
pub async fn rollback(
    connection: Connection,
    connection_options: &str,
    options: RollbackOptions<'_>,
    json: bool,
) -> Result<i32, CliError> {
    if options.index == 0 {
        return Err(CliError::Argument(
            "rollback index must be >= 1 (index 0 is the newest config-history row)".to_string(),
        ));
    }
    if options.confirm_id.is_none() && options.confirm_timeout_seconds.is_some() {
        return Err(CliError::Argument(
            "--confirm-timeout requires --confirm-id".to_string(),
        ));
    }
    if let Some(confirm_id) = options.confirm_id {
        validate_confirm_id(confirm_id)?;
    }
    if matches!(
        options.confirm_timeout_seconds,
        Some(timeout_seconds) if timeout_seconds > MAX_CONFIRM_TIMEOUT_SECONDS
    ) {
        return Err(CliError::Argument(format!(
            "--confirm-timeout must be <= {MAX_CONFIRM_TIMEOUT_SECONDS}"
        )));
    }
    let mut client = connection.config_listing_client();
    let resp = config_transaction_rpc(
        "RollbackConfigTransaction",
        "`rbgp config history`",
        client.rollback_config_transaction(RollbackConfigTransactionRequest {
            index: options.index,
            expected_runtime_snapshot_token: options
                .expected_runtime_snapshot_token
                .unwrap_or_default()
                .to_string(),
            client_request_id: options.client_request_id.unwrap_or_default().to_string(),
            comment: options.comment.unwrap_or_default().to_string(),
            confirm_id: options.confirm_id.unwrap_or_default().to_string(),
            confirm_timeout_seconds: options.confirm_timeout_seconds.unwrap_or_default(),
        }),
    )
    .await?
    .into_inner();

    print_apply_response(&resp, json, connection_options)?;
    transaction_exit_code(resp.status, 0)
}

fn rollback_eligible(entry: &crate::proto::ConfigHistoryEntry) -> bool {
    entry.index > 0
        && entry.provenance_status == crate::proto::ConfigHistoryProvenanceStatus::Recorded as i32
}

fn history_to_json(resp: &ListConfigHistoryResponse) -> serde_json::Value {
    serde_json::json!({
        "entries": resp.entries.iter().map(|entry| serde_json::json!({
            "index": entry.index,
            "timestamp_unix_seconds": entry.timestamp_unix_seconds,
            "timestamp": format_unix_utc_or_seconds(entry.timestamp_unix_seconds),
            "sha256": entry.sha256,
            "summary": entry.summary,
            "source_sha256": entry.source_sha256,
            "provenance_status": history_provenance_label(entry.provenance_status),
            // `None` (unrecorded/legacy/unreadable row) is JSON null; an empty
            // string records a transaction with no authenticated caller.
            "principal": entry.principal.as_deref(),
            "normalized_toml_bytes": entry.normalized_toml_bytes,
            "metadata_only_reason": entry.metadata_only_reason,
            "rollback_eligible": rollback_eligible(entry),
        })).collect::<Vec<_>>(),
        "human_text": resp.human_text,
    })
}

fn print_history_human(
    resp: &ListConfigHistoryResponse,
    connection_options: &str,
) -> Result<(), CliError> {
    for entry in &resp.entries {
        outln!("{}", history_human_line(entry))?;
    }
    output::print_text(&resp.human_text)?;
    if resp.entries.iter().any(rollback_eligible) {
        outln!(
            "Row 1 is not necessarily the previous running config. Preview the intended row N with `rbgp{connection_options} config diff --history N`."
        )?;
    }
    Ok(())
}

fn history_human_line(entry: &crate::proto::ConfigHistoryEntry) -> String {
    let short_hash = if entry.sha256.is_empty() {
        "-"
    } else {
        entry.sha256.get(..12).unwrap_or(&entry.sha256)
    };
    let mut line = format!(
        "{:>3}  {}  {}  {}{}  provenance={} principal={} source_sha256={}",
        entry.index,
        format_unix_utc_or_seconds(entry.timestamp_unix_seconds),
        short_hash,
        entry.summary,
        history_index_marker(entry),
        history_provenance_label(entry.provenance_status),
        history_principal_label(entry.principal.as_deref()),
        if entry.source_sha256.is_empty() {
            "-"
        } else {
            &entry.source_sha256
        },
    );
    if entry.provenance_status == crate::proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32 {
        use std::fmt::Write as _;
        let _ = write!(
            line,
            " metadata-only rollback-ineligible normalized_toml_bytes={} metadata_only_reason={}",
            entry.normalized_toml_bytes, entry.metadata_only_reason
        );
    }
    line
}

/// Render the optional principal as a human-line field. `None` is a row that
/// predates principal recording (or an unreadable/legacy row), shown as
/// `unknown`. `Some("")` records a transaction with no authenticated caller
/// (startup, SIGHUP reload, or an automatic rollback), shown as
/// `none (local or automatic)`. A resolved principal is quoted and escaped so
/// it stays one visually delimited value and cannot inject terminal control
/// sequences into the line.
fn history_principal_label(principal: Option<&str>) -> String {
    match principal {
        None => "unknown".to_string(),
        Some("") => "none (local or automatic)".to_string(),
        // Debug quoting escapes quotes, backslashes, and control characters.
        Some(name) => format!("{name:?}"),
    }
}

fn history_provenance_label(status: i32) -> &'static str {
    match crate::proto::ConfigHistoryProvenanceStatus::try_from(status) {
        Ok(crate::proto::ConfigHistoryProvenanceStatus::Recorded) => "recorded",
        Ok(crate::proto::ConfigHistoryProvenanceStatus::Unreadable) => "unreadable",
        Ok(crate::proto::ConfigHistoryProvenanceStatus::MetadataOnly) => "metadata_only",
        Ok(crate::proto::ConfigHistoryProvenanceStatus::Unspecified) | Err(_) => "unknown",
    }
}

fn history_index_marker(entry: &crate::proto::ConfigHistoryEntry) -> &'static str {
    if entry.index == 0 {
        " (newest, not necessarily running)"
    } else if rollback_eligible(entry) {
        " (can roll back)"
    } else {
        ""
    }
}

/// Latest instant a four-digit RFC 3339 year can express, 9999-12-31T23:59:59Z.
const MAX_RFC3339_UNIX_SECONDS: u64 = 253_402_300_799;

/// Render unix seconds as `YYYY-MM-DDTHH:MM:SSZ` without a date dependency
/// (Howard Hinnant's civil-from-days algorithm). `None` past year 9999, so a
/// daemon-supplied value near `u64::MAX` cannot overflow the day arithmetic;
/// callers then show the value as received.
pub(crate) fn format_unix_utc(unix_seconds: u64) -> Option<String> {
    if unix_seconds > MAX_RFC3339_UNIX_SECONDS {
        return None;
    }
    let days = i64::try_from(unix_seconds / 86_400).ok()?;
    let secs_of_day = unix_seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60,
    ))
}

/// RFC 3339 when representable, otherwise the decimal seconds as received.
fn format_unix_utc_or_seconds(unix_seconds: u64) -> String {
    format_unix_utc(unix_seconds).unwrap_or_else(|| unix_seconds.to_string())
}

/// Dump the daemon's effective running config: normalized TOML with
/// defaults resolved, selected default-empty policy lists omitted, and secrets
/// redacted server-side. `--json` re-renders the same document as JSON; the
/// daemon only ships TOML.
pub async fn effective(connection: Connection, json: bool) -> Result<(), CliError> {
    effective_with_deadline(connection, json, EFFECTIVE_CONFIG_RPC_TIMEOUT).await
}

async fn effective_with_deadline(
    connection: Connection,
    json: bool,
    budget: Duration,
) -> Result<(), CliError> {
    let mut client = connection.effective_config_client();
    let resp = rpc_with_timeout(
        "GetEffectiveConfig",
        budget,
        client.get_effective_config(GetEffectiveConfigRequest {}),
    )
    .await?
    .into_inner();

    if json {
        print_json(effective_to_json(&resp.toml)?)?;
    } else {
        output::print_text(&resp.toml)?;
    }
    Ok(())
}

/// Re-render the daemon's effective-config TOML document as JSON for `-j`.
fn effective_to_json(toml_text: &str) -> Result<serde_json::Value, CliError> {
    let value: toml::Value = toml::from_str(toml_text).map_err(|error| {
        CliError::Argument(format!(
            "daemon returned unparseable effective config TOML: {error}"
        ))
    })?;
    serde_json::to_value(value).map_err(|error| {
        CliError::Argument(format!(
            "failed to convert effective config to JSON: {error}"
        ))
    })
}

fn resolve_candidate_path(base_dir: &std::path::Path, value: &str) -> Result<String, CliError> {
    let p = std::path::Path::new(value);
    if p.is_absolute() {
        Ok(value.to_string())
    } else {
        let joined = base_dir.join(p);
        joined.to_str().map(|s| s.to_string()).ok_or_else(|| {
            CliError::Argument(format!("candidate path is not valid UTF-8: {value}"))
        })
    }
}

pub(crate) fn normalize_candidate_paths(
    raw: &str,
    candidate_file: &std::path::Path,
) -> Result<String, CliError> {
    let mut document: toml::Value = match toml::from_str(raw) {
        Ok(doc) => doc,
        Err(_) => return Ok(raw.to_string()),
    };

    let abs_candidate = std::path::absolute(candidate_file).map_err(|error| {
        CliError::Argument(format!("failed to resolve candidate path: {error}"))
    })?;
    let base_dir = abs_candidate
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let mut changed = false;

    if let Some(policy) = document
        .get_mut("policy")
        .and_then(toml::Value::as_table_mut)
    {
        for key in ["rpol_files", "rpol_roots"] {
            if let Some(paths) = policy.get_mut(key).and_then(toml::Value::as_array_mut) {
                for path in paths {
                    if let Some(s) = path.as_str()
                        && std::path::Path::new(s).is_relative()
                    {
                        *path = toml::Value::String(resolve_candidate_path(&base_dir, s)?);
                        changed = true;
                    }
                }
            }
        }
        if let Some(datasets) = policy
            .get_mut("datasets")
            .and_then(toml::Value::as_table_mut)
        {
            for (_, dataset) in datasets.iter_mut() {
                if let Some(path) = dataset.get_mut("path")
                    && let Some(s) = path.as_str()
                    && std::path::Path::new(s).is_relative()
                {
                    *path = toml::Value::String(resolve_candidate_path(&base_dir, s)?);
                    changed = true;
                }
            }
        }
    }

    if changed {
        toml::to_string(&document).map_err(|error| {
            CliError::Argument(format!("failed to serialize normalized candidate: {error}"))
        })
    } else {
        Ok(raw.to_string())
    }
}

fn read_candidate_toml(from_file: &str) -> Result<String, CliError> {
    use std::io::Read as _;

    let raw = (|| -> std::io::Result<String> {
        let mut file = std::fs::File::open(from_file)?;
        let before = file.metadata()?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;
        if before.is_file() {
            let after = file.metadata()?;
            rustbgpd_policy::datasets::check_unchanged_after_read(&before, &after, raw.len())?;
        }
        Ok(raw)
    })()
    .map_err(|error| CliError::Argument(format!("failed to read {from_file}: {error}")))?;
    normalize_candidate_paths(&raw, std::path::Path::new(from_file))
}

fn preflight_config_request(request: &impl Message, from_file: &str) -> Result<(), CliError> {
    let encoded_size = request.encoded_len();
    if encoded_size <= MAX_UNARY_CONFIG_REQUEST_BYTES {
        return Ok(());
    }

    Err(CliError::Argument(format!(
        "config request encoded size {encoded_size} bytes exceeds the {MAX_UNARY_CONFIG_REQUEST_BYTES}-byte gRPC unary request limit for candidate file {from_file}; run `rustbgpd --check` against that candidate, then coordinate replacement of the daemon config file and send SIGHUP. This fallback does not provide transactional apply or commit-confirm semantics"
    )))
}

fn validate_confirm_id(confirm_id: &str) -> Result<(), CliError> {
    if confirm_id.trim().is_empty() {
        return Err(CliError::Argument(
            "confirm_id must not be empty".to_string(),
        ));
    }
    if confirm_id.chars().count() > MAX_CONFIRM_ID_CHARS {
        return Err(CliError::Argument(format!(
            "confirm_id must be at most {MAX_CONFIRM_ID_CHARS} characters"
        )));
    }
    if confirm_id.chars().any(char::is_control) {
        return Err(CliError::Argument(
            "confirm_id must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

fn print_json(value: serde_json::Value) -> Result<(), CliError> {
    output::print_json_pretty(&value)
}

fn status_label(status: i32) -> &'static str {
    match ConfigTransactionPlanStatus::try_from(status)
        .unwrap_or(ConfigTransactionPlanStatus::Unspecified)
    {
        ConfigTransactionPlanStatus::Unspecified => "unspecified",
        ConfigTransactionPlanStatus::Noop => "noop",
        ConfigTransactionPlanStatus::Committable => "committable",
        ConfigTransactionPlanStatus::Rejected => "rejected",
    }
}

pub(crate) fn confirmation_status_label(status: i32) -> &'static str {
    match ConfigTransactionConfirmationStatus::try_from(status)
        .unwrap_or(ConfigTransactionConfirmationStatus::Unspecified)
    {
        ConfigTransactionConfirmationStatus::Unspecified => "unspecified",
        ConfigTransactionConfirmationStatus::None => "none",
        ConfigTransactionConfirmationStatus::Pending => "pending",
        ConfigTransactionConfirmationStatus::Confirmed => "confirmed",
        ConfigTransactionConfirmationStatus::Aborted => "aborted",
        ConfigTransactionConfirmationStatus::AutoReverted => "auto_reverted",
        ConfigTransactionConfirmationStatus::AutoRevertFailed => "auto_revert_failed",
        ConfigTransactionConfirmationStatus::AbortFailed => "abort_failed",
    }
}

fn diff_to_json(diff: Option<&DiffRuntimeConfigResponse>) -> serde_json::Value {
    let Some(diff) = diff else {
        return serde_json::Value::Null;
    };
    let parsed_diff_json = serde_json::from_str(&diff.diff_json)
        .unwrap_or_else(|_| serde_json::Value::String(diff.diff_json.clone()));
    serde_json::json!({
        "has_actionable_changes": diff.has_actionable_changes,
        "has_reload_applied_changes": diff.has_reload_applied_changes,
        "has_restart_required_changes": diff.has_restart_required_changes,
        "has_informational_changes": diff.has_informational_changes,
        "has_any_changes": diff.has_any_changes,
        "human_text": diff.human_text,
        "diff_json": parsed_diff_json,
    })
}

fn plan_to_json(
    resp: &ConfigTransactionPlanResponse,
    plan_token: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "status": status_label(resp.status),
        "runtime_snapshot_token": resp.runtime_snapshot_token,
        "diff": diff_to_json(resp.diff.as_ref()),
        "supported_sections": resp.supported_sections,
        "unsupported_sections": resp.unsupported_sections,
        "restart_required_sections": resp.restart_required_sections,
        "human_text": resp.human_text,
        "update_group_impact": update_group_impact_to_json(resp.update_group_impact.as_ref()),
        "plan_token": plan_token,
    })
}

fn apply_to_json(resp: &ConfigTransactionApplyResponse) -> serde_json::Value {
    serde_json::json!({
        "status": status_label(resp.status),
        "runtime_snapshot_token": resp.runtime_snapshot_token,
        "committed_sections": resp.committed_sections,
        "human_text": resp.human_text,
        "confirmation": confirmation_to_json(resp.confirmation.as_ref()),
        "update_group_impact": update_group_impact_to_json(resp.update_group_impact.as_ref()),
    })
}

fn update_group_impact_to_json(plan: Option<&UpdateGroupImpactPlan>) -> serde_json::Value {
    let Some(plan) = plan else {
        return serde_json::Value::Null;
    };
    let rollup = plan.rollup.as_ref();
    serde_json::json!({
        "schema_version": plan.schema_version,
        "entries": plan.entries.iter().map(|row| serde_json::json!({
            "peer": row.peer, "afi": row.afi, "safi": row.safi,
            "current": row.current, "candidate": row.candidate,
            "transition": row.transition, "reason": row.reason,
            "provenance": row.provenance, "local_resync": row.local_resync,
            "remote_route_refresh": row.remote_route_refresh,
        })).collect::<Vec<_>>(),
        "rollup": rollup.map(|value| serde_json::json!({
            "affected_peers": value.affected_peers,
            "affected_families": value.affected_families,
            "no_op": value.no_op, "regroup": value.regroup,
            "shared_migration": value.shared_migration,
            "private_resync": value.private_resync,
            "indeterminate": value.indeterminate,
            "projected_shared_groups": value.projected_shared_groups,
            "projected_private_views": value.projected_private_views,
            "local_resyncs": value.local_resyncs,
            "remote_route_refreshes": value.remote_route_refreshes,
        })),
        "capacity_class": plan.capacity_class,
        "capacity_basis": plan.capacity_basis,
    })
}

/// The neighbors whose routes the change computes again. The rows about groups
/// and sessions that have not negotiated yet are only in `--json`.
fn update_group_line(plan: Option<&UpdateGroupImpactPlan>) -> Option<String> {
    const SHOWN: usize = 10;
    let peers: BTreeSet<&str> = (plan?.entries.iter())
        .filter(|row| row.local_resync || row.remote_route_refresh)
        .map(|row| row.peer.as_str())
        .collect();
    if peers.is_empty() {
        return None;
    }
    let shown: Vec<_> = peers.iter().copied().take(SHOWN).collect();
    let more = match peers.len() - shown.len() {
        0 => String::new(),
        more => format!(" and {more} more (--json lists all)"),
    };
    Some(format!(
        "The routes sent to these neighbors are computed again: {}{more}",
        shown.join(", ")
    ))
}

fn confirmation_to_json(confirmation: Option<&ConfigTransactionConfirmation>) -> serde_json::Value {
    let Some(confirmation) = confirmation else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "status": confirmation_status_label(confirmation.status),
        "confirm_id": confirmation.confirm_id,
        "timeout_seconds": confirmation.timeout_seconds,
        "deadline_unix_seconds": confirmation.deadline_unix_seconds,
        "committed_sections": confirmation.committed_sections,
        "runtime_snapshot_token": confirmation.runtime_snapshot_token,
        "human_text": confirmation.human_text,
    })
}

fn confirm_to_json(resp: &ConfirmConfigTransactionResponse) -> serde_json::Value {
    serde_json::json!({
        "confirmation": confirmation_to_json(resp.confirmation.as_ref()),
        "human_text": resp.human_text,
    })
}

fn abort_to_json(resp: &AbortConfigTransactionResponse) -> serde_json::Value {
    serde_json::json!({
        "confirmation": confirmation_to_json(resp.confirmation.as_ref()),
        "runtime_snapshot_token": resp.runtime_snapshot_token,
        "human_text": resp.human_text,
    })
}

fn status_to_json(resp: &ConfigTransactionStatusResponse) -> serde_json::Value {
    serde_json::json!({
        "confirmation": confirmation_to_json(resp.confirmation.as_ref()),
        "human_text": resp.human_text,
    })
}

/// `human_text` holds the result and the sections; only the token is not in it.
fn print_plan_human(resp: &ConfigTransactionPlanResponse) -> Result<(), CliError> {
    output::print_text(&resp.human_text)?;
    print_transaction_tail(
        resp.status,
        &resp.runtime_snapshot_token,
        resp.update_group_impact.as_ref(),
    )
}

fn print_apply_human(resp: &ConfigTransactionApplyResponse) -> Result<(), CliError> {
    output::print_text(&resp.human_text)?;
    print_transaction_tail(
        resp.status,
        &resp.runtime_snapshot_token,
        resp.update_group_impact.as_ref(),
    )?;
    print_confirmation(resp.confirmation.as_ref(), &resp.runtime_snapshot_token)
}

/// `shown_token` is the token that the caller has printed already.
fn print_confirmation(
    confirmation: Option<&ConfigTransactionConfirmation>,
    shown_token: &str,
) -> Result<(), CliError> {
    let Some(confirmation) = confirmation else {
        return Ok(());
    };
    outln!(
        "Confirmation: {}",
        confirmation_status_label(confirmation.status)
    )?;
    if !confirmation.confirm_id.is_empty() {
        outln!("Confirm ID: {}", confirmation.confirm_id)?;
    }
    if confirmation.timeout_seconds > 0 {
        outln!("Confirm timeout: {}s", confirmation.timeout_seconds)?;
    }
    if confirmation.deadline_unix_seconds > 0 {
        outln!(
            "Confirm deadline: {}",
            format_unix_utc_or_seconds(confirmation.deadline_unix_seconds)
        )?;
    }
    if !confirmation.runtime_snapshot_token.is_empty()
        && confirmation.runtime_snapshot_token != shown_token
    {
        outln!(
            "Confirmation runtime snapshot token: {}",
            confirmation.runtime_snapshot_token
        )?;
    }
    if !confirmation.committed_sections.is_empty() {
        outln!(
            "Confirmation committed sections: {}",
            confirmation.committed_sections.join(", ")
        )?;
    }
    Ok(())
}

fn print_transaction_tail(
    status: i32,
    runtime_snapshot_token: &str,
    impact: Option<&UpdateGroupImpactPlan>,
) -> Result<(), CliError> {
    // A known status is what `human_text` starts with.
    if status_label(status) == "unspecified" {
        outln!("Status: unspecified")?;
    }
    if let Some(line) = update_group_line(impact) {
        outln!("{line}")?;
    }
    if !runtime_snapshot_token.is_empty() {
        outln!("Runtime snapshot token: {runtime_snapshot_token}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;
    use tonic::codegen::tokio_stream::StreamExt as _;

    #[test]
    fn reload_waits_for_a_record_started_at_or_after_the_signal() {
        let response = |started| GetLastSighupReloadResponse {
            record: Some(SighupReloadRecord {
                outcome: "complete".to_string(),
                started_monotonic_micros: started,
                ..Default::default()
            }),
            convergence: None,
        };
        let settled =
            |response: GetLastSighupReloadResponse| reload_settled_since(&response, 10).unwrap();
        assert!(!settled(GetLastSighupReloadResponse::default()));
        assert!(!settled(response(9)));
        assert!(settled(response(10)));
        assert!(settled(response(11)));
        // A daemon that predates the start stamp is refused, not polled.
        assert!(reload_settled_since(&response(0), 10).is_err());
        assert!(reload_settled_since(&response(0), u64::MAX).is_err());
    }

    #[tokio::test]
    async fn reload_refuses_a_tcp_endpoint_before_signalling() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let error = reload(
            connection,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(5),
            true,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("needs its local Unix socket"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn reload_refuses_a_daemon_without_reload_start_stamps() {
        let server = spawn_mock_server(None).await;
        *server.state.last_sighup_record.lock().await =
            Some(rustbgpd_api::proto::SighupReloadRecord {
                outcome: "complete".to_string(),
                ..Default::default()
            });
        let connection = connect(&server.addr, None).await.unwrap();
        let error = reload(
            connection,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(5),
            true,
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not report reload start times"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn reload_timeout_bounds_a_stalled_read() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .last_sighup_read_stall
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let started = std::time::Instant::now();
        let error = reload(
            connection,
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
            true,
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("timed out after 1s before SIGHUP was sent"),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn reload_exit_codes_follow_the_settled_outcome() {
        let code = |outcome: &str| {
            reload_exit_code(&SighupReloadRecord {
                outcome: outcome.to_string(),
                ..Default::default()
            })
        };
        assert_eq!(code("complete"), 0);
        assert_eq!(code("known_partial"), RELOAD_EXIT_KNOWN_PARTIAL);
        assert_eq!(code("rejected_no_effect"), RELOAD_EXIT_REJECTED);
        assert_eq!(code("task_failed"), RELOAD_EXIT_REJECTED);
        assert_eq!(code("unknown_future_outcome"), RELOAD_EXIT_REJECTED);
    }

    #[test]
    fn last_reload_json_projects_complete_record() {
        let record = SighupReloadRecord {
            started_unix_millis: 1_700_000_000_001,
            finished_unix_millis: 1_700_000_000_999,
            outcome: "known_partial".to_string(),
            route: "sequential".to_string(),
            reason_code: "step_rejected".to_string(),
            failure_bucket: "neighbors.reconcile".to_string(),
            failure_target: "192.0.2.1".to_string(),
            failure_detail: String::new(),
            applied_total: 33,
            applied: vec![crate::proto::SighupReloadEffect {
                bucket: "policy.add".to_string(),
                target: "edge".to_string(),
            }],
            applied_omitted: 32,
            unapplied_total: 1,
            unapplied: vec![crate::proto::SighupReloadEffect {
                bucket: "neighbors.reconcile".to_string(),
                target: "192.0.2.1".to_string(),
            }],
            unapplied_omitted: 0,
            started_monotonic_micros: 7,
            pending_restart_required_fields: vec!["[bmp].collectors[].address".to_string()],
        };
        assert_eq!(
            last_reload_to_json(&record),
            serde_json::json!({
                "started_unix_millis": 1_700_000_000_001_u64,
                "finished_unix_millis": 1_700_000_000_999_u64,
                "outcome": "known_partial",
                "route": "sequential",
                "reason_code": "step_rejected",
                "failure_bucket": "neighbors.reconcile",
                "failure_target": "192.0.2.1",
                "failure_detail": null,
                "applied_count": 33,
                "applied": [{"bucket": "policy.add", "target": "edge"}],
                "applied_omitted": 32,
                "unapplied_count": 1,
                "unapplied": [{"bucket": "neighbors.reconcile", "target": "192.0.2.1"}],
                "unapplied_omitted": 0,
                "pending_restart_required_fields": ["[bmp].collectors[].address"],
            })
        );
    }

    #[test]
    fn a_reload_that_could_not_read_the_file_names_the_check_command() {
        let rendered = |bucket: &str| {
            let record = SighupReloadRecord {
                outcome: "rejected_no_effect".to_string(),
                reason_code: "step_rejected".to_string(),
                failure_bucket: bucket.to_string(),
                failure_target: "[config]".to_string(),
                ..Default::default()
            };
            last_reload_human(Some(&record), None)
        };
        assert!(
            rendered("parse.preflight").contains(
                "Reason: step_rejected at parse.preflight [config]\n\
                 hint: run `rustbgpd --check` on the daemon's config file to see the line\n"
            ),
            "{}",
            rendered("parse.preflight")
        );
        let explained = SighupReloadRecord {
            outcome: "rejected_no_effect".to_string(),
            reason_code: "step_rejected".to_string(),
            failure_bucket: "parse.preflight".to_string(),
            failure_target: "[config]".to_string(),
            failure_detail: "config.toml:2:1: unknown field `asnn`\n".to_string(),
            ..Default::default()
        };
        let text = last_reload_human(Some(&explained), None);
        assert!(
            text.contains(
                "Reason: the config file did not load, so nothing changed\n\
                 config.toml:2:1: unknown field `asnn`\nhint: run `rustbgpd --check` on \
                 the daemon's config file to see the line\nApplied"
            ),
            "{text}"
        );
        assert_eq!(
            last_reload_to_json(&explained)
                .get("failure_detail")
                .and_then(serde_json::Value::as_str),
            Some("config.toml:2:1: unknown field `asnn`\n")
        );
        // Another step's failure is not in what `--check` reports.
        assert!(!rendered("neighbors.reconcile").contains("hint:"));
    }

    #[test]
    fn a_plan_names_each_neighbor_that_is_sent_its_routes_again() {
        use crate::proto::UpdateGroupFamilyImpact;
        let row = |peer: String, transition: &str, local_resync| UpdateGroupFamilyImpact {
            peer,
            transition: transition.to_string(),
            candidate: "indeterminate_session_negotiation".to_string(),
            local_resync,
            ..Default::default()
        };
        let line = |entries| {
            update_group_line(Some(&UpdateGroupImpactPlan {
                entries,
                ..Default::default()
            }))
        };
        assert_eq!(update_group_line(None), None);
        assert_eq!(
            line(vec![
                row("192.0.2.1".into(), "indeterminate", false),
                row("192.0.2.2".into(), "no_op", false),
            ]),
            None
        );
        // One row per family, one name per neighbor.
        assert_eq!(
            line(vec![
                row("192.0.2.1".into(), "regroup", true),
                row("192.0.2.1".into(), "private_resync", true),
                row("192.0.2.3".into(), "indeterminate", false),
            ])
            .unwrap(),
            "The routes sent to these neighbors are computed again: 192.0.2.1"
        );
        let many = (10..22).map(|n| row(format!("192.0.2.{n}"), "regroup", true));
        let text = line(many.collect()).unwrap();
        assert!(
            text.ends_with("192.0.2.19 and 2 more (--json lists all)"),
            "{text}"
        );
    }

    #[test]
    fn a_plan_of_the_live_file_names_the_reload() {
        assert_eq!(
            live_file_note(" -s unix:///run/g.sock", "/etc/rustbgpd/config.toml"),
            "note: /etc/rustbgpd/config.toml is the daemon's own config file, so `config apply` \
             refuses it as changed on disk; a reload applies this edit\n\
             next: rbgp -s unix:///run/g.sock reload"
        );
    }

    /// Opened for its start, a FIFO would block a command until a writer comes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_config_path_that_is_a_fifo_is_not_opened() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_PATH)
            .open(&path)
            .unwrap();
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(is_daemon_written(&file).is_err()));
        assert_eq!(
            result.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(true)
        );
    }

    #[test]
    fn only_a_file_with_the_daemon_header_counts_as_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let written = |text: &str| {
            std::fs::write(&path, text).unwrap();
            is_daemon_written(&std::fs::File::open(&path).unwrap()).unwrap()
        };
        assert!(!written("# my notes\n[global]\n"));
        assert!(!written(""));
        // The header is the daemon's own constant.
        let daemon = include_str!("../../../../src/config/mod.rs");
        let header = daemon
            .split_once("pub const PERSISTED_CONFIG_HEADER: &str = \"\\\n")
            .unwrap()
            .1;
        assert!(written(header));
        let note = first_rewrite_note(std::path::Path::new("/etc/rustbgpd/config.toml"));
        assert!(note.contains("comments") && note.contains("0600"), "{note}");
    }

    #[test]
    fn a_committable_plan_ends_with_the_apply_command() {
        let plan = |status: ConfigTransactionPlanStatus| ConfigTransactionPlanResponse {
            status: status as i32,
            runtime_snapshot_token: "kv2:ab:1".to_string(),
            ..Default::default()
        };
        let committable = plan(ConfigTransactionPlanStatus::Committable);
        assert_eq!(
            next_apply_line(&committable, None, "", "/etc/rustbgpd/new.toml").unwrap(),
            "next: rbgp config apply /etc/rustbgpd/new.toml \
             --expected-runtime-snapshot-token kv2:ab:1"
        );
        // Without the token, apply would plan the file again as it is then.
        assert_eq!(
            next_apply_line(&committable, Some("550e8400-e29b"), "", "new.toml").unwrap(),
            "next: rbgp config apply new.toml --expected-runtime-snapshot-token kv2:ab:1 \
             --plan-token 550e8400-e29b"
        );
        assert!(
            next_apply_line(&committable, None, "", "my file's.toml")
                .unwrap()
                .contains(r"apply 'my file'\''s.toml' --expected")
        );
        for status in [
            ConfigTransactionPlanStatus::Noop,
            ConfigTransactionPlanStatus::Rejected,
        ] {
            assert_eq!(next_apply_line(&plan(status), None, "", "new.toml"), None);
        }
    }

    #[test]
    fn the_apply_command_names_the_same_daemon_and_file() {
        let plan = ConfigTransactionPlanResponse {
            status: ConfigTransactionPlanStatus::Committable as i32,
            runtime_snapshot_token: "kv2:ab:1".to_string(),
            ..Default::default()
        };
        let options = connection_options(
            Some("https://192.0.2.1:50051"),
            Some("-token"),
            &TlsOptions {
                tls_ca: Some("/etc/pki/my ca.pem".into()),
                tls_cert: Some("client.pem".into()),
                tls_key: Some("client.key".into()),
                tls_server_name: Some("router.example".to_string()),
            },
        );
        assert_eq!(
            next_apply_line(&plan, None, &options, "-new.toml").unwrap(),
            "next: rbgp -s https://192.0.2.1:50051 --token-file ./-token \
             --tls-ca '/etc/pki/my ca.pem' --tls-cert client.pem --tls-key client.key \
             --tls-server-name router.example config apply ./-new.toml \
             --expected-runtime-snapshot-token kv2:ab:1"
        );
        assert_eq!(connection_options(None, None, &TlsOptions::default()), "");
    }

    #[test]
    fn last_reload_human_separates_every_line() {
        let record = SighupReloadRecord {
            outcome: "known_partial".to_string(),
            route: "sequential".to_string(),
            reason_code: "step_rejected".to_string(),
            failure_bucket: "neighbors.reconcile".to_string(),
            failure_target: "192.0.2.1".to_string(),
            applied_total: 1,
            applied: vec![crate::proto::SighupReloadEffect {
                bucket: "policy.add".to_string(),
                target: "edge".to_string(),
            }],
            unapplied_total: 1,
            unapplied: vec![crate::proto::SighupReloadEffect {
                bucket: "neighbors.reconcile".to_string(),
                target: "192.0.2.1".to_string(),
            }],
            ..Default::default()
        };
        let rendered = last_reload_human(Some(&record), None);
        assert!(!rendered.contains("Pending restart-required"));
        assert_eq!(
            last_reload_to_json(&record)["pending_restart_required_fields"],
            serde_json::json!([])
        );
        assert!(rendered.contains("Finished: 1970-01-01T00:00:00Z\nReason: "));
        assert!(rendered.contains("Applied operations: 1 (0 omitted)\nUnapplied operations: 1"));
        assert!(rendered.contains("  applied policy.add edge\n  unapplied neighbors.reconcile"));
        assert!(rendered.ends_with('\n'));
        assert!(!rendered.contains("next session"));
        let diagnostics = SighupReloadRecord {
            applied: ["[policy.explain]", "[policy.reject_retention]"]
                .map(|target| crate::proto::SighupReloadEffect {
                    bucket: "policy.explain.sync".to_string(),
                    target: target.to_string(),
                })
                .to_vec(),
            ..Default::default()
        };
        assert!(last_reload_human(Some(&diagnostics), None).ends_with(
            "\n[policy.explain], [policy.reject_retention]: applies at each neighbor's next \
             session; reset a neighbor to use it now.\n"
        ));
        assert_eq!(
            last_reload_human(None, None),
            "No SIGHUP reload has completed in this daemon process.\n"
        );
    }
    #[test]
    fn last_reload_reports_convergence_in_text_and_json() {
        let record = SighupReloadRecord {
            outcome: "complete".to_string(),
            route: "generation".to_string(),
            pending_restart_required_fields: vec![
                "[global].router_id".into(),
                "[mrt].output_dir".into(),
            ],
            ..Default::default()
        };
        let converging = SighupReloadConvergence {
            state: "converging".to_string(),
            pending_peers: 2,
            oldest_pending_seconds: 75,
        };
        let rendered = last_reload_human(Some(&record), Some(&converging));
        assert!(
            rendered.contains(
                "Pending restart-required fields: [global].router_id, [mrt].output_dir\n"
            )
        );
        assert!(rendered.ends_with(
            "Convergence: converging (2 peers with a RIB outbound resync pending, oldest 00:01:15)\n"
        ));
        assert_eq!(
            last_reload_response_to_json(&GetLastSighupReloadResponse {
                record: Some(record.clone()),
                convergence: Some(converging),
            })["convergence"],
            serde_json::json!({"state": "converging", "pending_peers": 2, "oldest_pending_seconds": 75})
        );
        for (state, line) in [
            (
                "converged",
                "Convergence: converged (no RIB outbound resync pending)\n",
            ),
            (
                "applied",
                "Convergence: applied (the RIB has not reported outbound state yet)\n",
            ),
        ] {
            let convergence = SighupReloadConvergence {
                state: state.to_string(),
                ..Default::default()
            };
            assert!(last_reload_human(Some(&record), Some(&convergence)).ends_with(line));
        }
        let unmeasured = GetLastSighupReloadResponse {
            record: Some(record.clone()),
            convergence: None,
        };
        assert!(last_reload_response_to_json(&unmeasured)["convergence"].is_null());
        assert!(!last_reload_human(Some(&record), None).contains("Convergence"));
    }

    // Field 1's one-byte tag plus the four-byte length varint used by a
    // candidate whose encoded request reaches the 4 MiB boundary.
    const PROTOBUF_STRING_FIELD_OVERHEAD_AT_LIMIT: usize = 5;

    #[tokio::test]
    async fn frame_streams_share_candidate_and_materialize_one_bounded_chunk_at_a_time() {
        let candidate = Arc::new("x".repeat(8 * 1024 * 1024 + 17));
        let mut stream = PlanFrameStream::new(Arc::clone(&candidate), Some("kv1:old:1"));
        assert!(Arc::ptr_eq(&candidate, &stream.cursor.candidate));
        assert_eq!(Arc::strong_count(&candidate), 2);
        let metadata = stream.next().await.unwrap();
        assert!(matches!(
            metadata.frame,
            Some(crate::proto::stream_plan_config_transaction_request::Frame::Metadata(_))
        ));
        assert_eq!(stream.cursor.offset, 0);
        let chunk = stream.next().await.unwrap();
        let Some(crate::proto::stream_plan_config_transaction_request::Frame::CandidateChunk(
            chunk,
        )) = chunk.frame
        else {
            panic!("expected first candidate chunk");
        };
        assert_eq!(chunk.len(), STREAM_CONFIG_CHUNK_BYTES);
        assert_eq!(stream.cursor.offset, STREAM_CONFIG_CHUNK_BYTES);
        assert!(Arc::ptr_eq(&candidate, &stream.cursor.candidate));
        let mut streamed_bytes = chunk.len();
        drop(chunk);
        let mut end = None;
        while let Some(frame) = stream.next().await {
            match frame.frame.unwrap() {
                crate::proto::stream_plan_config_transaction_request::Frame::CandidateChunk(
                    chunk,
                ) => {
                    assert!(!chunk.is_empty());
                    assert!(chunk.len() <= STREAM_CONFIG_CHUNK_BYTES);
                    streamed_bytes += chunk.len();
                }
                crate::proto::stream_plan_config_transaction_request::Frame::End(value) => {
                    assert!(end.replace(value).is_none());
                }
                crate::proto::stream_plan_config_transaction_request::Frame::Metadata(_) => {
                    panic!("metadata repeated")
                }
            }
        }
        let end = end.expect("end frame");
        assert_eq!(streamed_bytes, candidate.len());
        assert_eq!(end.candidate_length, candidate.len() as u64);
        assert_eq!(
            end.candidate_sha256,
            Sha256::digest(candidate.as_bytes()).to_vec()
        );

        let metadata = StreamApplyConfigMetadata {
            version: STREAM_CONFIG_FRAME_VERSION,
            plan_token: "plan".to_string(),
            expected_runtime_snapshot_token: "runtime".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        };
        let mut apply_stream = ApplyFrameStream::new(Arc::clone(&candidate), metadata.clone());
        let first = apply_stream.next().await.unwrap();
        assert!(matches!(
            first.frame,
            Some(crate::proto::stream_apply_config_transaction_request::Frame::Metadata(value))
                if value == metadata
        ));
        assert!(Arc::ptr_eq(&candidate, &apply_stream.cursor.candidate));
        let mut apply_bytes = 0usize;
        let mut apply_end = None;
        while let Some(frame) = apply_stream.next().await {
            match frame.frame.unwrap() {
                crate::proto::stream_apply_config_transaction_request::Frame::CandidateChunk(
                    chunk,
                ) => {
                    assert!(!chunk.is_empty());
                    assert!(chunk.len() <= STREAM_CONFIG_CHUNK_BYTES);
                    apply_bytes += chunk.len();
                }
                crate::proto::stream_apply_config_transaction_request::Frame::End(value) => {
                    assert!(apply_end.replace(value).is_none());
                }
                crate::proto::stream_apply_config_transaction_request::Frame::Metadata(_) => {
                    panic!("apply metadata repeated")
                }
            }
        }
        let apply_end = apply_end.expect("apply end frame");
        assert_eq!(apply_bytes, candidate.len());
        assert_eq!(apply_end.candidate_length, candidate.len() as u64);
        assert_eq!(
            apply_end.candidate_sha256,
            Sha256::digest(candidate.as_bytes()).to_vec()
        );
    }

    #[tokio::test]
    async fn actual_rpcs_pull_plan_and_apply_frames_incrementally_under_backpressure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        let candidate_len = 16 * 1024 * 1024 + 17;
        let candidate = format!(
            "{LAZY_PULL_PROOF_MARKER}{}",
            "x".repeat(candidate_len - LAZY_PULL_PROOF_MARKER.len())
        );
        std::fs::write(&path, candidate).unwrap();
        let expected_frames = 1 + 17 + 1;
        let server = spawn_mock_server(None).await;
        server
            .state
            .config_streaming_enabled
            .store(true, Ordering::SeqCst);

        PLAN_FRAME_POLLS.store(0, Ordering::SeqCst);
        server
            .state
            .config_stream_plan_pause_after_metadata
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let plan_path = path.to_string_lossy().into_owned();
        let plan_task = tokio::spawn(async move {
            plan(connection, "", &plan_path, Some("kv1:planned:1"), true).await
        });
        server
            .state
            .config_stream_plan_metadata_seen
            .notified()
            .await;
        tokio::task::yield_now().await;
        assert!(
            PLAN_FRAME_POLLS.load(Ordering::SeqCst) < expected_frames,
            "the Plan stream was fully materialized before the RPC accepted its first frame"
        );
        server.state.config_stream_plan_resume.notify_one();
        assert_eq!(plan_task.await.unwrap().unwrap(), 2);
        assert_eq!(PLAN_FRAME_POLLS.load(Ordering::SeqCst), expected_frames);

        APPLY_FRAME_POLLS.store(0, Ordering::SeqCst);
        server
            .state
            .config_stream_apply_pause_after_metadata
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let apply_path = path.to_string_lossy().into_owned();
        let apply_task = tokio::spawn(async move {
            apply(
                connection,
                "",
                ApplyOptions {
                    from_file: &apply_path,
                    expected_runtime_snapshot_token: "kv1:planned:1",
                    plan_token: Some("stream-plan-token"),
                    client_request_id: None,
                    comment: None,
                    confirm_id: None,
                    confirm_timeout_seconds: None,
                },
                true,
            )
            .await
        });
        server
            .state
            .config_stream_apply_metadata_seen
            .notified()
            .await;
        tokio::task::yield_now().await;
        assert!(
            APPLY_FRAME_POLLS.load(Ordering::SeqCst) < expected_frames,
            "the Apply stream was fully materialized before the RPC accepted its first frame"
        );
        server.state.config_stream_apply_resume.notify_one();
        apply_task.await.unwrap().unwrap();
        assert_eq!(APPLY_FRAME_POLLS.load(Ordering::SeqCst), expected_frames);
    }

    fn candidate_at_diff_request_limit() -> String {
        "x".repeat(MAX_UNARY_CONFIG_REQUEST_BYTES - PROTOBUF_STRING_FIELD_OVERHEAD_AT_LIMIT)
    }

    #[tokio::test]
    async fn diff_sends_candidate_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let has_changes = diff(connection, path.to_str().unwrap(), true)
            .await
            .unwrap();

        assert!(has_changes, "mock serves a changed diff → exit code 1");
        assert_eq!(server.state.config_diff_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            server.state.last_config_diff.lock().await.as_deref(),
            Some("[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n")
        );
    }

    #[tokio::test]
    async fn diff_accepts_request_at_exact_unary_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        let candidate = candidate_at_diff_request_limit();
        let request = DiffRuntimeConfigRequest {
            candidate_toml: candidate.clone(),
        };
        assert_eq!(request.encoded_len(), MAX_UNARY_CONFIG_REQUEST_BYTES);
        std::fs::write(&path, candidate).unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        diff(connection, path.to_str().unwrap(), true)
            .await
            .expect("an exactly-at-limit request must reach the RPC");

        assert_eq!(server.state.config_diff_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn diff_rejects_plus_one_before_rpc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        let mut candidate = candidate_at_diff_request_limit();
        candidate.push('x');
        let request = DiffRuntimeConfigRequest {
            candidate_toml: candidate.clone(),
        };
        assert_eq!(request.encoded_len(), MAX_UNARY_CONFIG_REQUEST_BYTES + 1);
        std::fs::write(&path, candidate).unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = diff(connection, path.to_str().unwrap(), true)
            .await
            .expect_err("a plus-one request must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message)
                if message.contains("4194305 bytes")
                    && message.contains("4194304-byte")
                    && message.contains(path.to_str().unwrap())
                    && message.contains("rustbgpd --check")
                    && message.contains("replacement")
                    && message.contains("SIGHUP")
                    && message.contains("does not provide transactional apply or commit-confirm semantics")),
            "{err:?}"
        );
        assert_eq!(server.state.config_diff_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn diff_without_changes_reports_no_changes_for_exit_code_0() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        server
            .state
            .config_diff_no_changes
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        let has_changes = diff(connection, path.to_str().unwrap(), true)
            .await
            .unwrap();

        assert!(!has_changes, "no-changes diff must map to exit code 0");
    }

    #[tokio::test]
    async fn diff_rpc_error_maps_to_cli_error_for_exit_code_2() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        *server.state.config_diff_error.lock().await = Some((
            tonic::Code::InvalidArgument,
            "candidate config invalid".to_string(),
        ));
        let connection = connect(&server.addr, None).await.unwrap();

        let result = diff(connection, path.to_str().unwrap(), true).await;

        assert!(result.is_err(), "daemon error must take the error path");
    }

    #[test]
    fn diff_exit_codes_follow_diff1() {
        assert_eq!(diff_exit_code(false), 0);
        assert_eq!(diff_exit_code(true), 1);
    }

    #[test]
    fn transaction_exit_codes_separate_rejected_and_fail_closed_on_unknown() {
        for (committable, expected) in [(2, 2), (0, 0)] {
            let code = |status: ConfigTransactionPlanStatus| {
                transaction_exit_code(status as i32, committable).unwrap()
            };
            assert_eq!(code(ConfigTransactionPlanStatus::Noop), 0);
            assert_eq!(code(ConfigTransactionPlanStatus::Committable), expected);
            assert_eq!(code(ConfigTransactionPlanStatus::Rejected), EXIT_REJECTED);
            for status in [ConfigTransactionPlanStatus::Unspecified as i32, 999] {
                assert!(matches!(
                    transaction_exit_code(status, committable),
                    Err(CliError::Argument(_))
                ));
            }
        }
    }

    #[tokio::test]
    async fn effective_fetches_running_config() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        effective(connection, false).await.unwrap();

        assert_eq!(
            server.state.config_effective_calls.load(Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn effective_json_renders_config_as_structured_json() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        effective(connection, true).await.unwrap();

        assert_eq!(
            server.state.config_effective_calls.load(Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn effective_to_json_produces_structured_config() {
        // The RPC carries a TOML document, not per-setting proto fields. Keep
        // the response exhaustive and preserve unknown keys without a schema.
        let response = crate::proto::GetEffectiveConfigResponse {
            toml: r#"
[global]
asn = 65000
router_id = "192.0.2.1"
[[neighbors]]
address = "192.0.2.2"
hold_time = 90
remote_asn = 65001
families = ["ipv6_unicast", "ipv4_unicast"]
[neighbors.bfd]
enabled = false
[future_settings]
"key.with.dots" = "redacted\nvalue"
empty = []
negative = -9223372036854775808
positive = 9223372036854775807
ratio = 1.25
nested = [{ label = "first", values = [3, 1, 3] }, { label = "second", values = [] }]
"#
            .to_string(),
        };
        assert_eq!(
            effective_to_json(&response.toml).unwrap(),
            serde_json::json!({
                "global": {"asn": 65000, "router_id": "192.0.2.1"},
                "neighbors": [{
                    "address": "192.0.2.2", "hold_time": 90, "remote_asn": 65001,
                    "families": ["ipv6_unicast", "ipv4_unicast"], "bfd": {"enabled": false},
                }],
                "future_settings": {
                    "key.with.dots": "redacted\nvalue", "empty": [],
                    "negative": i64::MIN, "positive": i64::MAX, "ratio": 1.25,
                    "nested": [
                        {"label": "first", "values": [3, 1, 3]},
                        {"label": "second", "values": []},
                    ],
                },
            })
        );
        assert_eq!(effective_to_json("").unwrap(), serde_json::json!({}));
    }

    #[test]
    fn effective_to_json_rejects_unparseable_toml() {
        // A daemon reply that is not parseable TOML must error rather
        // than print garbage.
        assert!(effective_to_json("not = [valid").is_err());
    }

    #[tokio::test]
    async fn effective_rpc_error_maps_to_cli_error() {
        let server = spawn_mock_server(None).await;
        *server.state.config_effective_error.lock().await = Some((
            tonic::Code::PermissionDenied,
            "sensitive_read required".to_string(),
        ));
        let connection = connect(&server.addr, None).await.unwrap();

        let result = effective(connection, false).await;

        assert!(result.is_err(), "daemon error must take the exit-1 path");
    }

    #[tokio::test]
    async fn effective_stops_at_its_response_deadline() {
        let server = spawn_mock_server(None).await;
        // The mock accepts the request and holds its response for a minute.
        server
            .state
            .effective_config_delay_ms
            .store(60_000, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        let error = tokio::time::timeout(
            Duration::from_secs(10),
            effective_with_deadline(connection, false, Duration::from_millis(250)),
        )
        .await
        .expect("config effective waited past its response deadline")
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            "deadline exceeded: GetEffectiveConfig response timed out after 0.25s"
        );
        assert_eq!(
            server.state.config_effective_calls.load(Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn plan_sends_candidate_file_and_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let code = plan(
            connection,
            "",
            path.to_str().unwrap(),
            Some("kv1:old:1"),
            true,
        )
        .await
        .unwrap();

        assert_eq!(code, 2, "committable plan → exit code 2");
        assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 1);
        let request = server.state.last_config_plan.lock().await.clone().unwrap();
        assert_eq!(
            request.candidate_toml,
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n"
        );
        assert_eq!(request.expected_runtime_snapshot_token, "kv1:old:1");
    }

    #[tokio::test]
    async fn plan_rejects_oversized_populated_request_before_rpc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, candidate_at_diff_request_limit()).unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = plan(
            connection,
            "",
            path.to_str().unwrap(),
            Some("plan-token-must-not-leak"),
            true,
        )
        .await
        .expect_err("an oversized plan request must fail before RPC");

        let CliError::Argument(message) = err else {
            panic!("expected a local argument error, got {err:?}");
        };
        assert!(!message.contains("plan-token-must-not-leak"));
        assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn plan_noop_reports_no_changes_for_exit_code_0() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        server.state.config_plan_noop.store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        let code = plan(connection, "", path.to_str().unwrap(), None, true)
            .await
            .unwrap();

        assert_eq!(code, 0, "noop plan must map to exit code 0");
    }

    #[tokio::test]
    async fn apply_sends_candidate_token_and_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: "kv1:old:1",
                plan_token: None,
                client_request_id: Some("deploy-123"),
                comment: Some("roll candidate"),
                confirm_id: Some("confirm-123"),
                confirm_timeout_seconds: Some(120),
            },
            true,
        )
        .await
        .unwrap();

        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 1);
        let request = server.state.last_config_apply.lock().await.clone().unwrap();
        assert_eq!(
            request.candidate_toml,
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n"
        );
        assert_eq!(request.expected_runtime_snapshot_token, "kv1:old:1");
        assert_eq!(request.client_request_id, "deploy-123");
        assert_eq!(request.comment, "roll candidate");
        assert_eq!(request.confirm_id, "confirm-123");
        assert_eq!(request.confirm_timeout_seconds, 120);
    }

    #[tokio::test]
    async fn apply_auto_plans_and_streams_more_than_eight_mib_without_unary_calls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        let marker = b"STREAM_CLI_CANDIDATE_MARKER";
        let mut candidate = vec![b'x'; 8 * 1024 * 1024 + 19];
        candidate[..marker.len()].copy_from_slice(marker);
        std::fs::write(&path, &candidate).unwrap();
        let server = spawn_mock_server(None).await;
        server
            .state
            .config_streaming_enabled
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: "kv1:planned:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: None,
            },
            true,
        )
        .await
        .unwrap();

        assert_eq!(
            server.state.config_stream_plan_calls.load(Ordering::SeqCst),
            1
        );
        assert_eq!(
            server
                .state
                .config_stream_apply_calls
                .load(Ordering::SeqCst),
            1
        );
        assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 0);
        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
        let metadata = server
            .state
            .last_stream_apply_metadata
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(metadata.plan_token, "stream-plan-token");
        assert_eq!(metadata.expected_runtime_snapshot_token, "kv1:planned:1");
        assert_eq!(
            server
                .state
                .last_stream_apply_candidate
                .lock()
                .await
                .as_deref(),
            Some(candidate.as_slice())
        );
    }

    #[tokio::test]
    async fn apply_with_explicit_plan_token_skips_plan_and_preserves_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        server
            .state
            .config_streaming_enabled
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: "kv1:planned:1",
                plan_token: Some("manual-plan-token"),
                client_request_id: Some("stream-deploy"),
                comment: Some("safe rollout"),
                confirm_id: Some("stream-confirm"),
                confirm_timeout_seconds: Some(321),
            },
            true,
        )
        .await
        .unwrap();

        assert_eq!(
            server.state.config_stream_plan_calls.load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            server
                .state
                .config_stream_apply_calls
                .load(Ordering::SeqCst),
            1
        );
        let metadata = server
            .state
            .last_stream_apply_metadata
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(metadata.plan_token, "manual-plan-token");
        assert_eq!(metadata.expected_runtime_snapshot_token, "kv1:planned:1");
        assert_eq!(metadata.client_request_id, "stream-deploy");
        assert_eq!(metadata.comment, "safe rollout");
        assert_eq!(metadata.confirm_id, "stream-confirm");
        assert_eq!(metadata.confirm_timeout_seconds, 321);
    }

    #[tokio::test]
    async fn implicit_plan_noop_or_rejected_returns_structured_receipt_without_apply() {
        for status in [
            ConfigTransactionPlanStatus::Noop,
            ConfigTransactionPlanStatus::Rejected,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("candidate.toml");
            std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
            let server = spawn_mock_server(None).await;
            server
                .state
                .config_streaming_enabled
                .store(true, Ordering::SeqCst);
            server
                .state
                .config_stream_plan_status
                .store(status as usize, Ordering::SeqCst);
            let connection = connect(&server.addr, None).await.unwrap();

            let response = apply_response(
                connection,
                ApplyOptions {
                    from_file: path.to_str().unwrap(),
                    expected_runtime_snapshot_token: "kv1:planned:1",
                    plan_token: None,
                    client_request_id: None,
                    comment: None,
                    confirm_id: None,
                    confirm_timeout_seconds: None,
                },
            )
            .await
            .unwrap();

            assert_eq!(response.status, status as i32);
            assert_eq!(response.runtime_snapshot_token, "kv1:planned:1");
            assert!(response.committed_sections.is_empty());
            assert_eq!(
                response.human_text,
                "Config transaction is committable by v1.\n"
            );
            assert!(response.confirmation.is_none());
            assert!(response.update_group_impact.is_none());

            assert_eq!(
                server.state.config_stream_plan_calls.load(Ordering::SeqCst),
                1
            );
            assert_eq!(
                server
                    .state
                    .config_stream_apply_calls
                    .load(Ordering::SeqCst),
                0
            );
            assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn implicit_plan_unknown_status_is_terminal_without_apply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        server
            .state
            .config_streaming_enabled
            .store(true, Ordering::SeqCst);
        server
            .state
            .config_stream_plan_status
            .store(999, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        let error = apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: "kv1:planned:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: None,
            },
            true,
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("invalid streamed plan status"));
        assert_eq!(
            server
                .state
                .config_stream_apply_calls
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn streaming_call_sites_fallback_only_for_exact_empty_unimplemented() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();

        let exact = spawn_mock_server(None).await;
        exact
            .state
            .config_streaming_enabled
            .store(true, Ordering::SeqCst);
        *exact.state.config_stream_apply_error.lock().await =
            Some((tonic::Code::Unimplemented, String::new(), Vec::new()));
        let connection = connect(&exact.addr, None).await.unwrap();
        apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: "kv1:planned:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: None,
            },
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            exact.state.config_stream_plan_calls.load(Ordering::SeqCst),
            1
        );
        assert_eq!(exact.state.config_apply_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            exact
                .state
                .last_config_apply
                .lock()
                .await
                .as_ref()
                .unwrap()
                .expected_runtime_snapshot_token,
            "kv1:planned:1"
        );

        for error in [
            (tonic::Code::Unimplemented, String::new(), Vec::new()),
            (
                tonic::Code::Unimplemented,
                "disabled".to_string(),
                Vec::new(),
            ),
            (tonic::Code::Unimplemented, String::new(), vec![1]),
            (tonic::Code::Unavailable, String::new(), Vec::new()),
        ] {
            let server = spawn_mock_server(None).await;
            *server.state.config_stream_apply_error.lock().await = Some(error);
            let connection = connect(&server.addr, None).await.unwrap();
            let result = apply(
                connection,
                "",
                ApplyOptions {
                    from_file: path.to_str().unwrap(),
                    expected_runtime_snapshot_token: "kv1:planned:1",
                    plan_token: Some("must-not-fallback"),
                    client_request_id: None,
                    comment: None,
                    confirm_id: None,
                    confirm_timeout_seconds: None,
                },
                true,
            )
            .await;
            assert!(result.is_err());
            assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
        }

        for error in [
            (
                tonic::Code::Unimplemented,
                "disabled".to_string(),
                Vec::new(),
            ),
            (tonic::Code::Unimplemented, String::new(), vec![1]),
            (tonic::Code::Unavailable, String::new(), Vec::new()),
        ] {
            let server = spawn_mock_server(None).await;
            *server.state.config_stream_plan_error.lock().await = Some(error);
            let connection = connect(&server.addr, None).await.unwrap();
            let result = plan(
                connection,
                "",
                path.to_str().unwrap(),
                Some("kv1:planned:1"),
                true,
            )
            .await;
            assert!(result.is_err());
            assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn apply_counts_metadata_and_redacts_oversize_error_before_rpc() {
        const CANDIDATE_SECRET: &str = "candidate-secret-must-not-leak";
        const TOKEN_SECRET: &str = "token-secret-must-not-leak";
        const COMMENT_SECRET: &str = "comment-secret-must-not-leak";

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        let mut candidate = "x".repeat(
            MAX_UNARY_CONFIG_REQUEST_BYTES
                - PROTOBUF_STRING_FIELD_OVERHEAD_AT_LIMIT
                - CANDIDATE_SECRET.len(),
        );
        candidate.push_str(CANDIDATE_SECRET);
        assert_eq!(
            DiffRuntimeConfigRequest {
                candidate_toml: candidate.clone(),
            }
            .encoded_len(),
            MAX_UNARY_CONFIG_REQUEST_BYTES,
            "candidate-only arithmetic would admit this payload"
        );
        let populated_request = ApplyConfigTransactionRequest {
            candidate_toml: candidate.clone(),
            expected_runtime_snapshot_token: TOKEN_SECRET.to_string(),
            client_request_id: "deploy-secret-must-not-leak".to_string(),
            comment: COMMENT_SECRET.to_string(),
            confirm_id: "confirm-secret-must-not-leak".to_string(),
            confirm_timeout_seconds: 120,
        };
        let populated_size = populated_request.encoded_len();
        assert!(populated_size > MAX_UNARY_CONFIG_REQUEST_BYTES);
        std::fs::write(&path, candidate).unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: TOKEN_SECRET,
                plan_token: None,
                client_request_id: Some("deploy-secret-must-not-leak"),
                comment: Some(COMMENT_SECRET),
                confirm_id: Some("confirm-secret-must-not-leak"),
                confirm_timeout_seconds: Some(120),
            },
            true,
        )
        .await
        .expect_err("metadata must push the populated apply request over the limit");

        let CliError::Argument(message) = err else {
            panic!("expected a local argument error, got {err:?}");
        };
        assert!(message.contains(&format!("{populated_size} bytes")));
        for secret in [
            CANDIDATE_SECRET,
            TOKEN_SECRET,
            "deploy-secret-must-not-leak",
            COMMENT_SECRET,
            "confirm-secret-must-not-leak",
        ] {
            assert!(!message.contains(secret), "error leaked {secret}");
        }
        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn apply_rejects_empty_local_metadata_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        for (plan_token, confirm_id, timeout, expected) in [
            (Some(""), None, None, "--plan-token must not be empty"),
            (Some(" \t"), None, None, "--plan-token must not be empty"),
            (None, Some(""), Some(120), "confirm_id must not be empty"),
            (
                None,
                Some("bad\nid"),
                Some(120),
                "confirm_id must not contain control characters",
            ),
        ] {
            let err = apply(
                connection.clone(),
                "",
                ApplyOptions {
                    from_file: "/does/not/matter.toml",
                    expected_runtime_snapshot_token: "kv1:old:1",
                    plan_token,
                    client_request_id: None,
                    comment: None,
                    confirm_id,
                    confirm_timeout_seconds: timeout,
                },
                true,
            )
            .await
            .expect_err("empty local metadata must fail before file access or RPC");
            assert!(matches!(err, CliError::Argument(ref message) if message == expected));
        }
    }

    #[test]
    fn client_confirm_bounds_match_the_daemon() {
        assert_eq!(MAX_CONFIRM_ID_CHARS, rustbgpd_api::MAX_CONFIRM_ID_CHARS);
        assert_eq!(
            MAX_CONFIRM_TIMEOUT_SECONDS,
            rustbgpd_api::MAX_CONFIRM_TIMEOUT_SECONDS
        );
    }

    #[tokio::test]
    async fn apply_rejects_too_long_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let confirm_id = "x".repeat(MAX_CONFIRM_ID_CHARS + 1);

        let err = apply(
            connection,
            "",
            ApplyOptions {
                from_file: "/does/not/matter.toml",
                expected_runtime_snapshot_token: "kv1:old:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: Some(confirm_id.as_str()),
                confirm_timeout_seconds: Some(120),
            },
            true,
        )
        .await
        .expect_err("over-limit confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must be at most 128 characters"),
            "{err:?}"
        );
        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn apply_rejects_confirm_timeout_without_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = apply(
            connection,
            "",
            ApplyOptions {
                from_file: "/does/not/matter.toml",
                expected_runtime_snapshot_token: "kv1:old:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: Some(120),
            },
            true,
        )
        .await
        .expect_err("confirm timeout without confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "--confirm-timeout requires --confirm-id"),
            "{err:?}"
        );
        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn apply_rejects_too_large_confirm_timeout_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = apply(
            connection,
            "",
            ApplyOptions {
                from_file: "/does/not/matter.toml",
                expected_runtime_snapshot_token: "kv1:old:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: Some("deploy-123"),
                confirm_timeout_seconds: Some(MAX_CONFIRM_TIMEOUT_SECONDS + 1),
            },
            true,
        )
        .await
        .expect_err("over-limit confirm timeout must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "--confirm-timeout must be <= 86400"),
            "{err:?}"
        );
        assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn confirm_sends_confirm_id() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        confirm(connection, "confirm-123", true).await.unwrap();

        assert_eq!(server.state.config_confirm_calls.load(Ordering::SeqCst), 1);
        let request = server
            .state
            .last_config_confirm
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.confirm_id, "confirm-123");
    }

    #[tokio::test]
    async fn confirm_rejects_empty_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = confirm(connection, "", true)
            .await
            .expect_err("empty confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must not be empty"),
            "{err:?}"
        );
        assert_eq!(server.state.config_confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn confirm_rejects_invalid_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = confirm(connection, "   ", true)
            .await
            .expect_err("blank confirm_id must fail before RPC");
        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must not be empty"),
            "{err:?}"
        );

        let connection = connect(&server.addr, None).await.unwrap();
        let err = confirm(connection, "bad\nid", true)
            .await
            .expect_err("control-character confirm_id must fail before RPC");
        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must not contain control characters"),
            "{err:?}"
        );

        assert_eq!(server.state.config_confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn confirm_rpc_error_maps_to_cli_error() {
        let server = spawn_mock_server(None).await;
        *server.state.config_confirm_error.lock().await =
            Some((tonic::Code::FailedPrecondition, "no pending".to_string()));
        let connection = connect(&server.addr, None).await.unwrap();

        let err = confirm(connection, "confirm-123", true)
            .await
            .expect_err("confirm RPC error must surface as CLI error");

        assert!(
            matches!(err, CliError::Rpc(ref message) if message.contains("no pending")),
            "{err:?}"
        );
        assert_eq!(server.state.config_confirm_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn abort_sends_confirm_id() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        abort(connection, "confirm-123", true).await.unwrap();

        assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 1);
        let request = server.state.last_config_abort.lock().await.clone().unwrap();
        assert_eq!(request.confirm_id, "confirm-123");
    }

    #[tokio::test]
    async fn abort_rejects_empty_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = abort(connection, "", true)
            .await
            .expect_err("empty confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must not be empty"),
            "{err:?}"
        );
        assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn abort_rejects_too_long_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let confirm_id = "x".repeat(MAX_CONFIRM_ID_CHARS + 1);

        let err = abort(connection, &confirm_id, true)
            .await
            .expect_err("over-limit confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must be at most 128 characters"),
            "{err:?}"
        );
        assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn abort_rejects_control_char_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = abort(connection, "bad\nid", true)
            .await
            .expect_err("control-character confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "confirm_id must not contain control characters"),
            "{err:?}"
        );
        assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn abort_rpc_error_maps_to_cli_error() {
        let server = spawn_mock_server(None).await;
        *server.state.config_abort_error.lock().await =
            Some((tonic::Code::Internal, "abort failed".to_string()));
        let connection = connect(&server.addr, None).await.unwrap();

        let err = abort(connection, "confirm-123", true)
            .await
            .expect_err("abort RPC error must surface as CLI error");

        assert!(
            matches!(err, CliError::Rpc(ref message) if message.contains("abort failed")),
            "{err:?}"
        );
        assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn status_calls_config_status_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        status(connection, true, "").await.unwrap();

        assert_eq!(server.state.config_status_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn status_rpc_error_maps_to_cli_error() {
        let server = spawn_mock_server(None).await;
        *server.state.config_status_error.lock().await =
            Some((tonic::Code::Internal, "status unavailable".to_string()));
        let connection = connect(&server.addr, None).await.unwrap();

        let err = status(connection, true, "")
            .await
            .expect_err("status RPC error must surface as CLI error");

        assert!(
            matches!(err, CliError::Rpc(ref message) if message.contains("status unavailable")),
            "{err:?}"
        );
        assert_eq!(server.state.config_status_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_printed_name_is_one_argument_and_not_an_option() {
        for (name, argument) in [
            ("edge-out", "edge-out"),
            ("-h", "-- -h"),
            ("-it's one", r"-- '-it'\''s one'"),
            ("two words", "'two words'"),
        ] {
            assert_eq!(name_argument(name), argument);
        }
    }

    #[test]
    fn confirm_window_footer_only_for_open_confirmations() {
        let pending = ConfigTransactionConfirmation {
            status: ConfigTransactionConfirmationStatus::Pending as i32,
            confirm_id: "deploy-1".to_string(),
            timeout_seconds: 120,
            deadline_unix_seconds: 4_102_444_800,
            committed_sections: Vec::new(),
            runtime_snapshot_token: String::new(),
            human_text: String::new(),
        };
        let footer = confirm_window_footer(Some(&pending), "").unwrap();
        assert!(
            footer.contains("keep before 2100-01-01T00:00:00Z: rbgp config confirm deploy-1"),
            "{footer}"
        );
        assert!(
            footer.contains("undo now: rbgp config abort deploy-1"),
            "{footer}"
        );

        // Pending with no deadline is still applying; neither action is valid yet.
        let mut applying = pending.clone();
        applying.deadline_unix_seconds = 0;
        assert_eq!(
            confirm_window_footer(Some(&applying), " -s addr").as_deref(),
            Some("still applying; check rbgp -s addr config status")
        );

        let mut confirmed = pending.clone();
        confirmed.status = ConfigTransactionConfirmationStatus::Confirmed as i32;
        assert!(confirm_window_footer(Some(&confirmed), "").is_none());
        assert!(confirm_window_footer(None, "").is_none());

        // History must not offer another rollback or contradict recovery advice.
        for status in [
            ConfigTransactionConfirmationStatus::AbortFailed,
            ConfigTransactionConfirmationStatus::AutoRevertFailed,
        ] {
            let mut failed = pending.clone();
            failed.status = status as i32;
            assert_eq!(
                confirm_window_footer(Some(&failed), " -s addr").as_deref(),
                Some("rollback failed; check rbgp -s addr config status")
            );
            for advice in [
                "Recovery is required. Config mutations are fenced.",
                "The transaction is still pending: retry abort, confirm, or restart.",
            ] {
                failed.human_text = advice.to_owned();
                assert_eq!(
                    confirm_window_footer(Some(&failed), "").as_deref(),
                    Some(advice)
                );
            }
        }

        // The daemon reports an ambiguous outcome as "none" with an ID.
        let mut none = pending;
        none.status = ConfigTransactionConfirmationStatus::None as i32;
        assert!(
            confirm_window_footer(Some(&none), "")
                .unwrap()
                .contains("restart rustbgpd")
        );
        none.confirm_id.clear();
        assert!(confirm_window_footer(Some(&none), "").is_none());
    }

    #[test]
    fn confirmation_status_labels_include_abort_failed() {
        assert_eq!(
            confirmation_status_label(ConfigTransactionConfirmationStatus::AbortFailed as i32),
            "abort_failed"
        );
    }

    #[test]
    fn plan_json_shape_is_stable() {
        // Keep generated responses and nested messages exhaustive: a new proto
        // field requires an explicit projection decision. Full JSON assertions
        // also catch fields disappearing from the existing projection.
        let mut response = ConfigTransactionPlanResponse {
            status: ConfigTransactionPlanStatus::Rejected as i32,
            runtime_snapshot_token: "kv1:planned:1".to_string(),
            diff: Some(DiffRuntimeConfigResponse {
                has_actionable_changes: true,
                has_reload_applied_changes: true,
                has_restart_required_changes: false,
                has_informational_changes: false,
                has_any_changes: true,
                human_text: "Reload-applied changes:\n".to_string(),
                diff_json: "{\"reload_applied\":{\"peers\":[\"192.0.2.1\"]}}".to_string(),
            }),
            supported_sections: vec!["[[fib_tables]]".to_string()],
            unsupported_sections: vec!["[policy]".to_string()],
            restart_required_sections: vec!["[global]".to_string()],
            human_text: "Config transaction is rejected.\n".to_string(),
            update_group_impact: Some(UpdateGroupImpactPlan {
                schema_version: 1,
                entries: vec![crate::proto::UpdateGroupFamilyImpact {
                    peer: "192.0.2.1".to_string(),
                    afi: 1,
                    safi: 128,
                    current: "plan-group-001".to_string(),
                    candidate: "private-view-002".to_string(),
                    transition: "private_resync".to_string(),
                    reason: "policy_peer_context".to_string(),
                    provenance: "runtime_groupability_classifier".to_string(),
                    local_resync: true,
                    remote_route_refresh: false,
                }],
                rollup: Some(crate::proto::UpdateGroupImpactRollup {
                    // Distinct counters expose accidental field substitutions.
                    affected_peers: 2,
                    affected_families: 3,
                    no_op: 5,
                    regroup: 7,
                    shared_migration: 11,
                    private_resync: 13,
                    indeterminate: 17,
                    projected_shared_groups: 19,
                    projected_private_views: 23,
                    local_resyncs: 29,
                    remote_route_refreshes: u32::MAX,
                }),
                capacity_class: "within_mixed".to_string(),
                capacity_basis: "receipt envelope".to_string(),
            }),
        };
        let mut expected = serde_json::json!({
            "status": "rejected",
            "runtime_snapshot_token": "kv1:planned:1",
            "diff": {
                "has_actionable_changes": true,
                "has_reload_applied_changes": true,
                "has_restart_required_changes": false,
                "has_informational_changes": false,
                "has_any_changes": true,
                "human_text": "Reload-applied changes:\n",
                "diff_json": {"reload_applied": {"peers": ["192.0.2.1"]}},
            },
            "supported_sections": ["[[fib_tables]]"],
            "unsupported_sections": ["[policy]"],
            "restart_required_sections": ["[global]"],
            "human_text": "Config transaction is rejected.\n",
            "update_group_impact": {
                "schema_version": 1,
                "entries": [{
                    "peer": "192.0.2.1", "afi": 1, "safi": 128,
                    "current": "plan-group-001", "candidate": "private-view-002",
                    "transition": "private_resync", "reason": "policy_peer_context",
                    "provenance": "runtime_groupability_classifier",
                    "local_resync": true, "remote_route_refresh": false,
                }],
                "rollup": {
                    "affected_peers": 2, "affected_families": 3,
                    "no_op": 5, "regroup": 7, "shared_migration": 11,
                    "private_resync": 13, "indeterminate": 17,
                    "projected_shared_groups": 19, "projected_private_views": 23,
                    "local_resyncs": 29, "remote_route_refreshes": u32::MAX,
                },
                "capacity_class": "within_mixed",
                "capacity_basis": "receipt envelope",
            },
            "plan_token": "plan:stream:2",
        });
        assert_eq!(plan_to_json(&response, Some("plan:stream:2")), expected);

        // The embedded diff is parsed when valid and retained as a string when
        // malformed. The streaming plan token is separate from the proto token.
        response.diff.as_mut().unwrap().diff_json = "not JSON".to_string();
        expected["diff"]["diff_json"] = serde_json::json!("not JSON");
        expected["plan_token"] = serde_json::Value::Null;
        assert_eq!(plan_to_json(&response, None), expected);

        response.diff = None;
        response.update_group_impact = None;
        expected["diff"] = serde_json::Value::Null;
        expected["update_group_impact"] = serde_json::Value::Null;
        assert_eq!(plan_to_json(&response, None), expected);

        response.status = 999;
        expected["status"] = serde_json::json!("unspecified");
        assert_eq!(plan_to_json(&response, None), expected);
    }

    #[test]
    fn apply_json_shape_is_stable() {
        let mut response = ConfigTransactionApplyResponse {
            status: ConfigTransactionPlanStatus::Committable as i32,
            runtime_snapshot_token: "kv1:committed:2".to_string(),
            committed_sections: vec!["[[dynamic_neighbors]]".to_string()],
            human_text: "Committed [[dynamic_neighbors]] transaction.\n".to_string(),
            confirmation: Some(ConfigTransactionConfirmation {
                status: ConfigTransactionConfirmationStatus::Pending as i32,
                confirm_id: "confirm-123".to_string(),
                timeout_seconds: 120,
                deadline_unix_seconds: u64::MAX,
                committed_sections: vec!["[[dynamic_neighbors]]".to_string()],
                runtime_snapshot_token: "kv1:confirmation:3".to_string(),
                human_text: "Confirmed config transaction is pending confirmation.".to_string(),
            }),
            update_group_impact: Some(UpdateGroupImpactPlan {
                schema_version: 1,
                entries: Vec::new(),
                rollup: None,
                capacity_class: "indeterminate".to_string(),
                capacity_basis: "no negotiated families".to_string(),
            }),
        };
        let mut expected = serde_json::json!({
            "status": "committable",
            "runtime_snapshot_token": "kv1:committed:2",
            "committed_sections": ["[[dynamic_neighbors]]"],
            "human_text": "Committed [[dynamic_neighbors]] transaction.\n",
            "confirmation": {
                "status": "pending",
                "confirm_id": "confirm-123",
                "timeout_seconds": 120,
                "deadline_unix_seconds": u64::MAX,
                "committed_sections": ["[[dynamic_neighbors]]"],
                "runtime_snapshot_token": "kv1:confirmation:3",
                "human_text": "Confirmed config transaction is pending confirmation.",
            },
            "update_group_impact": {
                "schema_version": 1,
                "entries": [],
                "rollup": null,
                "capacity_class": "indeterminate",
                "capacity_basis": "no negotiated families",
            },
        });
        assert_eq!(apply_to_json(&response), expected);

        response.confirmation = None;
        response.update_group_impact = None;
        response.committed_sections.clear();
        expected["confirmation"] = serde_json::Value::Null;
        expected["update_group_impact"] = serde_json::Value::Null;
        expected["committed_sections"] = serde_json::json!([]);
        assert_eq!(apply_to_json(&response), expected);
    }

    #[test]
    fn status_json_shape_is_stable() {
        let mut response = ConfigTransactionStatusResponse {
            confirmation: Some(ConfigTransactionConfirmation {
                status: ConfigTransactionConfirmationStatus::AutoRevertFailed as i32,
                confirm_id: "confirm-456".to_string(),
                timeout_seconds: 180,
                deadline_unix_seconds: 1_787_000_001,
                committed_sections: vec!["[[fib_tables]]".to_string()],
                runtime_snapshot_token: "kv1:pending:4".to_string(),
                human_text: "Automatic revert failed.".to_string(),
            }),
            human_text: "Confirmed config transaction requires recovery.\n".to_string(),
        };
        let mut expected = serde_json::json!({
            "confirmation": {
                "status": "auto_revert_failed",
                "confirm_id": "confirm-456",
                "timeout_seconds": 180,
                "deadline_unix_seconds": 1_787_000_001u64,
                "committed_sections": ["[[fib_tables]]"],
                "runtime_snapshot_token": "kv1:pending:4",
                "human_text": "Automatic revert failed.",
            },
            "human_text": "Confirmed config transaction requires recovery.\n",
        });
        assert_eq!(status_to_json(&response), expected);

        response.confirmation.as_mut().unwrap().status = 999;
        expected["confirmation"]["status"] = serde_json::json!("unspecified");
        assert_eq!(status_to_json(&response), expected);
    }

    #[test]
    fn confirm_and_abort_json_shapes_are_complete() {
        let confirmation = ConfigTransactionConfirmation {
            status: ConfigTransactionConfirmationStatus::Confirmed as i32,
            confirm_id: "confirmed-handle".to_string(),
            timeout_seconds: u32::MAX,
            deadline_unix_seconds: u64::MAX,
            committed_sections: vec!["[[neighbors]]".to_string(), "[global]".to_string()],
            runtime_snapshot_token: "kv1:nested:7".to_string(),
            human_text: "nested confirmation text".to_string(),
        };
        let mut confirm = ConfirmConfigTransactionResponse {
            confirmation: Some(confirmation.clone()),
            human_text: "outer confirmation text\n".to_string(),
        };
        let mut expected_confirmation = serde_json::json!({
            "status": "confirmed", "confirm_id": "confirmed-handle",
            "timeout_seconds": u32::MAX, "deadline_unix_seconds": u64::MAX,
            "committed_sections": ["[[neighbors]]", "[global]"],
            "runtime_snapshot_token": "kv1:nested:7",
            "human_text": "nested confirmation text",
        });
        assert_eq!(
            confirm_to_json(&confirm),
            serde_json::json!({
                "confirmation": expected_confirmation,
                "human_text": "outer confirmation text\n",
            })
        );
        confirm.confirmation = None;
        assert_eq!(
            confirm_to_json(&confirm),
            serde_json::json!({
                "confirmation": null, "human_text": "outer confirmation text\n",
            })
        );

        let mut abort = AbortConfigTransactionResponse {
            confirmation: Some(confirmation),
            runtime_snapshot_token: "kv1:outer:9".to_string(),
            human_text: "outer abort text\n".to_string(),
        };
        for (status, label) in [
            (
                ConfigTransactionConfirmationStatus::Aborted as i32,
                "aborted",
            ),
            (
                ConfigTransactionConfirmationStatus::AbortFailed as i32,
                "abort_failed",
            ),
            (999, "unspecified"),
        ] {
            abort.confirmation.as_mut().unwrap().status = status;
            expected_confirmation["status"] = serde_json::json!(label);
            assert_eq!(
                abort_to_json(&abort),
                serde_json::json!({
                    "confirmation": expected_confirmation,
                    "runtime_snapshot_token": "kv1:outer:9",
                    "human_text": "outer abort text\n",
                })
            );
        }
        abort.confirmation = None;
        assert_eq!(
            abort_to_json(&abort),
            serde_json::json!({
                "confirmation": null, "runtime_snapshot_token": "kv1:outer:9",
                "human_text": "outer abort text\n",
            })
        );
    }

    #[tokio::test]
    async fn history_calls_list_config_history_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        history(connection, true, "").await.unwrap();

        assert_eq!(server.state.config_history_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn history_json_shape_is_stable() {
        use crate::proto::ConfigHistoryProvenanceStatus as Provenance;
        // Exhaustive literals force decisions for new proto fields; the full
        // expected object also catches losses from the current projection.
        for (status, label, eligible) in [
            (Provenance::Recorded as i32, "recorded", true),
            // The reserved LEGACY_TOML_ONLY value an old server could send.
            (2, "unknown", false),
            (Provenance::Unreadable as i32, "unreadable", false),
            (Provenance::MetadataOnly as i32, "metadata_only", false),
            (Provenance::Unspecified as i32, "unknown", false),
            (999, "unknown", false),
        ] {
            let mut response = ListConfigHistoryResponse {
                entries: vec![crate::proto::ConfigHistoryEntry {
                    index: u32::MAX,
                    timestamp_unix_seconds: 1_787_000_000,
                    sha256: "ab".repeat(32),
                    summary: "distinct retained row".to_string(),
                    source_sha256: "cd".repeat(32),
                    normalized_toml_bytes: u64::MAX,
                    metadata_only_reason: "retained metadata reason".to_string(),
                    provenance_status: status,
                    principal: Some("ops@example".to_string()),
                }],
                human_text: "history response\n".to_string(),
            };
            let mut expected = serde_json::json!({
                "entries": [{
                    "index": u32::MAX,
                    "timestamp_unix_seconds": 1_787_000_000,
                    "timestamp": "2026-08-17T20:53:20Z",
                    "sha256": "ab".repeat(32),
                    "summary": "distinct retained row",
                    "source_sha256": "cd".repeat(32),
                    "normalized_toml_bytes": u64::MAX,
                    "metadata_only_reason": "retained metadata reason",
                    "provenance_status": label,
                    "principal": "ops@example",
                    "rollback_eligible": eligible,
                }],
                "human_text": "history response\n",
            });
            let mut older = response.entries[0].clone();
            older.index = u32::MAX - 1;
            older.summary = "distinct older row".to_string();
            // A row recorded before principals were stored has no field.
            older.principal = None;
            response.entries.push(older);
            let mut expected_older = expected["entries"][0].clone();
            expected_older["index"] = serde_json::json!(u32::MAX - 1);
            expected_older["summary"] = serde_json::json!("distinct older row");
            expected_older["principal"] = serde_json::Value::Null;
            expected["entries"]
                .as_array_mut()
                .unwrap()
                .push(expected_older);
            assert_eq!(history_to_json(&response), expected);
            response.entries[0].index = 0;
            expected["entries"][0]["index"] = serde_json::json!(0);
            expected["entries"][0]["rollback_eligible"] = serde_json::json!(false);
            assert_eq!(history_to_json(&response), expected);
        }
        assert_eq!(
            history_to_json(&ListConfigHistoryResponse {
                entries: vec![],
                human_text: String::new(),
            }),
            serde_json::json!({"entries": [], "human_text": ""})
        );
    }

    #[test]
    fn history_human_line_retains_toml_hash_and_adds_provenance() {
        // Red proof: removing the old 12-character TOML hash or either new
        // human field changes these exact rendered lines.
        let recorded = crate::proto::ConfigHistoryEntry {
            index: 0,
            timestamp_unix_seconds: 1_787_000_000,
            sha256: "ab".repeat(32),
            summary: "asn 65001".to_string(),
            source_sha256: "cd".repeat(32),
            normalized_toml_bytes: 0,
            metadata_only_reason: String::new(),
            provenance_status: crate::proto::ConfigHistoryProvenanceStatus::Recorded.into(),
            principal: Some("ops@example".to_string()),
        };
        assert_eq!(
            history_human_line(&recorded),
            format!(
                "  0  2026-08-17T20:53:20Z  {}  asn 65001 (newest, not necessarily running)  provenance=recorded principal=\"ops@example\" source_sha256={}",
                "ab".repeat(6),
                "cd".repeat(32)
            )
        );

        let unreadable = crate::proto::ConfigHistoryEntry {
            index: 1,
            timestamp_unix_seconds: 0,
            sha256: String::new(),
            summary: "(unreadable config history entry)".to_string(),
            source_sha256: String::new(),
            normalized_toml_bytes: 0,
            metadata_only_reason: String::new(),
            provenance_status: crate::proto::ConfigHistoryProvenanceStatus::Unreadable.into(),
            principal: None,
        };
        assert_eq!(
            history_human_line(&unreadable),
            "  1  1970-01-01T00:00:00Z  -  (unreadable config history entry)  provenance=unreadable principal=unknown source_sha256=-"
        );
    }

    #[test]
    fn history_metadata_is_explicitly_rollback_ineligible_in_human_and_json() {
        let metadata = crate::proto::ConfigHistoryEntry {
            index: 1,
            sha256: "ab".repeat(32),
            source_sha256: "cd".repeat(32),
            provenance_status: crate::proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32,
            normalized_toml_bytes: 10 * 1024 * 1024 + 1,
            metadata_only_reason: "normalized_toml_exceeds_v2_payload_limit".into(),
            ..Default::default()
        };
        let human = history_human_line(&metadata);
        assert!(human.contains("metadata-only rollback-ineligible"));
        assert!(human.contains("normalized_toml_bytes=10485761"));
        assert!(human.contains(&metadata.metadata_only_reason));
        let mut eligible = metadata.clone();
        eligible.provenance_status = crate::proto::ConfigHistoryProvenanceStatus::Recorded as i32;
        let mut newest = eligible.clone();
        newest.index = 0;
        let mut unknown = metadata.clone();
        unknown.provenance_status = 999;
        let json = history_to_json(&ListConfigHistoryResponse {
            entries: vec![metadata, eligible, newest, unknown],
            ..Default::default()
        });
        assert_eq!(json["entries"][0]["provenance_status"], "metadata_only");
        assert_eq!(
            json["entries"][0]["normalized_toml_bytes"],
            10 * 1024 * 1024 + 1
        );
        assert_eq!(
            json["entries"][0]["metadata_only_reason"],
            "normalized_toml_exceeds_v2_payload_limit"
        );
        for (index, expected) in [false, true, false, false].into_iter().enumerate() {
            assert_eq!(json["entries"][index]["rollback_eligible"], expected);
            assert!(json["entries"][index]["principal"].is_null());
        }
    }

    #[test]
    fn history_principal_preserves_absent_empty_and_named() {
        let entry =
            |index: u32, principal: Option<&str>, status| crate::proto::ConfigHistoryEntry {
                index,
                timestamp_unix_seconds: 1_787_000_000,
                sha256: "ab".repeat(32),
                summary: "asn 65001".to_string(),
                source_sha256: String::new(),
                normalized_toml_bytes: 0,
                metadata_only_reason: String::new(),
                provenance_status: status,
                principal: principal.map(str::to_string),
            };
        let recorded = crate::proto::ConfigHistoryProvenanceStatus::Recorded as i32;
        let metadata = crate::proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32;
        let json = history_to_json(&ListConfigHistoryResponse {
            entries: vec![
                entry(0, None, recorded),
                entry(1, Some(""), recorded),
                entry(2, Some("ops@example"), recorded),
                entry(3, Some("svc \"rbgp\""), metadata),
            ],
            ..Default::default()
        });
        // Absent is a pre-change/unrecorded row; an empty string records a
        // transaction with no authenticated caller; names stay verbatim.
        assert!(json["entries"][0]["principal"].is_null());
        assert_eq!(json["entries"][1]["principal"], "");
        assert_eq!(json["entries"][2]["principal"], "ops@example");
        assert_eq!(json["entries"][3]["principal"], "svc \"rbgp\"");

        assert_eq!(history_principal_label(None), "unknown");
        assert_eq!(
            history_principal_label(Some("")),
            "none (local or automatic)"
        );
        assert_eq!(
            history_principal_label(Some("ops@example")),
            "\"ops@example\""
        );
        // Quoting keeps quotes, control characters, and line breaks from
        // spilling into adjacent fields or terminal control sequences.
        assert_eq!(
            history_principal_label(Some("svc \"rbgp\"")),
            "\"svc \\\"rbgp\\\"\""
        );
        assert_eq!(history_principal_label(Some("two words")), "\"two words\"");
        assert_eq!(
            history_principal_label(Some("line\nbreak")),
            "\"line\\nbreak\""
        );
        assert_eq!(history_principal_label(Some("tab\tsep")), "\"tab\\tsep\"");
        assert_eq!(
            history_principal_label(Some("esc\u{1b}[31m")),
            "\"esc\\u{1b}[31m\""
        );
        let absent = history_human_line(&entry(0, None, recorded));
        assert!(absent.contains("principal=unknown "));
        // Principal projection does not depend on provenance status.
        let metadata_line = history_human_line(&entry(3, Some("ops@example"), metadata));
        assert!(metadata_line.contains("principal=\"ops@example\" "));
        assert!(metadata_line.contains("metadata-only rollback-ineligible"));
    }

    #[test]
    fn only_older_recorded_rows_can_roll_back() {
        let mut entry = crate::proto::ConfigHistoryEntry {
            provenance_status: crate::proto::ConfigHistoryProvenanceStatus::Recorded as i32,
            ..Default::default()
        };
        assert!(!history_index_marker(&entry).contains("can roll back"));
        entry.index = 1;
        assert!(history_index_marker(&entry).contains("can roll back"));
        entry.provenance_status = crate::proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32;
        assert!(!history_index_marker(&entry).contains("can roll back"));
        entry.provenance_status = 999;
        assert!(!history_index_marker(&entry).contains("can roll back"));
    }

    #[test]
    fn format_unix_utc_renders_known_instants() {
        assert_eq!(format_unix_utc(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_utc(1_787_000_000).unwrap(),
            "2026-08-17T20:53:20Z"
        );
        // Leap-year day.
        assert_eq!(
            format_unix_utc(1_709_164_800).unwrap(),
            "2024-02-29T00:00:00Z"
        );
    }

    /// Regression: a daemon value near `u64::MAX` overflowed the day
    /// arithmetic (a debug panic, garbage in release). The last four-digit
    /// year still renders; one second later and `u64::MAX` fall back to the
    /// decimal value.
    #[test]
    fn format_unix_utc_falls_back_outside_four_digit_years() {
        assert_eq!(
            format_unix_utc(253_402_300_799).unwrap(),
            "9999-12-31T23:59:59Z"
        );
        assert_eq!(format_unix_utc(253_402_300_800), None);
        assert_eq!(format_unix_utc(u64::MAX), None);
        assert_eq!(format_unix_utc_or_seconds(u64::MAX), u64::MAX.to_string());
        assert_eq!(format_unix_utc_or_seconds(0), "1970-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn rollback_sends_index_and_metadata() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        rollback(
            connection,
            "",
            RollbackOptions {
                index: 2,
                expected_runtime_snapshot_token: Some("kv1:old:1"),
                client_request_id: Some("deploy-99"),
                comment: Some("undo bad change"),
                confirm_id: Some("rollback-1"),
                confirm_timeout_seconds: Some(120),
            },
            true,
        )
        .await
        .unwrap();

        assert_eq!(server.state.config_rollback_calls.load(Ordering::SeqCst), 1);
        let request = server
            .state
            .last_config_rollback
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.index, 2);
        assert_eq!(request.expected_runtime_snapshot_token, "kv1:old:1");
        assert_eq!(request.client_request_id, "deploy-99");
        assert_eq!(request.comment, "undo bad change");
        assert_eq!(request.confirm_id, "rollback-1");
        assert_eq!(request.confirm_timeout_seconds, 120);
    }

    #[tokio::test]
    async fn rollback_rejects_index_zero_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = rollback(
            connection,
            "",
            RollbackOptions {
                index: 0,
                expected_runtime_snapshot_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: None,
            },
            true,
        )
        .await
        .expect_err("rollback 0 must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message)
                if message.contains("index must be >= 1")
                    && message.contains("newest config-history row")
                    && !message.contains("running")),
            "{err:?}"
        );
        assert_eq!(server.state.config_rollback_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rollback_rejects_confirm_timeout_without_confirm_id_before_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let err = rollback(
            connection,
            "",
            RollbackOptions {
                index: 1,
                expected_runtime_snapshot_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: Some(120),
            },
            true,
        )
        .await
        .expect_err("confirm timeout without confirm_id must fail before RPC");

        assert!(
            matches!(err, CliError::Argument(ref message) if message == "--confirm-timeout requires --confirm-id"),
            "{err:?}"
        );
        assert_eq!(server.state.config_rollback_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rollback_rpc_error_maps_to_cli_error() {
        let server = spawn_mock_server(None).await;
        *server.state.config_rollback_error.lock().await = Some((
            tonic::Code::FailedPrecondition,
            "cannot roll back: config history has 1 retained entry".to_string(),
        ));
        let connection = connect(&server.addr, None).await.unwrap();

        let err = rollback(
            connection,
            "",
            RollbackOptions {
                index: 5,
                expected_runtime_snapshot_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: None,
            },
            true,
        )
        .await
        .expect_err("daemon rejection must surface as CLI error");

        assert!(
            matches!(err, CliError::Rpc(ref message) if message.contains("cannot roll back")),
            "{err:?}"
        );
        assert_eq!(server.state.config_rollback_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn status_json_confirmation_null_when_absent() {
        let value = status_to_json(&ConfigTransactionStatusResponse {
            confirmation: None,
            human_text: "No confirmed config transaction.\n".to_string(),
        });
        assert_eq!(
            value,
            serde_json::json!({
                "confirmation": null,
                "human_text": "No confirmed config transaction.\n",
            })
        );
    }

    #[test]
    fn normalize_candidate_paths_rewrites_relative_rpol_and_dataset_paths() {
        let dir = tempfile::tempdir().unwrap();
        let candidate_path = dir.path().join("candidate.toml");
        let canonical_dir = std::path::absolute(dir.path()).unwrap();
        let raw = r#"[policy]
rpol_files = ["policy/ixp.rpol"]
rpol_roots = ["policy"]

[policy.datasets.client-origins]
path = "datasets/client-origins.list"
"#;
        let normalized = normalize_candidate_paths(raw, &candidate_path).unwrap();
        let doc: toml::Value = toml::from_str(&normalized).unwrap();
        let policy = doc.get("policy").unwrap();
        let rpol_files = policy.get("rpol_files").unwrap().as_array().unwrap();
        assert_eq!(
            rpol_files[0].as_str().unwrap(),
            canonical_dir.join("policy/ixp.rpol").to_str().unwrap()
        );
        let rpol_roots = policy.get("rpol_roots").unwrap().as_array().unwrap();
        assert_eq!(
            rpol_roots[0].as_str().unwrap(),
            canonical_dir.join("policy").to_str().unwrap()
        );
        let datasets = policy.get("datasets").unwrap().as_table().unwrap();
        assert_eq!(
            datasets["client-origins"]["path"].as_str().unwrap(),
            canonical_dir
                .join("datasets/client-origins.list")
                .to_str()
                .unwrap()
        );
    }

    #[test]
    fn normalize_candidate_paths_preserves_absolute_paths() {
        let dir = tempfile::tempdir().unwrap();
        let candidate_path = dir.path().join("candidate.toml");
        let raw = r#"[policy]
rpol_files = ["/etc/rustbgpd/policy/ixp.rpol"]
rpol_roots = ["/etc/rustbgpd/policy"]

[policy.datasets.client-origins]
path = "/var/lib/rustbgpd/datasets/client-origins.list"
"#;
        let normalized = normalize_candidate_paths(raw, &candidate_path).unwrap();
        assert_eq!(normalized, raw);
    }

    #[test]
    fn normalize_candidate_paths_preserves_symlinked_base_directory() {
        let temp = tempfile::tempdir().unwrap();
        let real_dir = temp.path().join("gen-1");
        std::fs::create_dir_all(&real_dir).unwrap();
        let symlink_dir = temp.path().join("current");
        std::os::unix::fs::symlink(&real_dir, &symlink_dir).unwrap();

        let candidate_path = symlink_dir.join("config.toml");
        let raw = r#"[policy]
rpol_files = ["policy/ixp.rpol"]
rpol_roots = ["policy"]

[policy.datasets.client-origins]
path = "datasets/client-origins.list"
"#;
        let normalized = normalize_candidate_paths(raw, &candidate_path).unwrap();
        let doc: toml::Value = toml::from_str(&normalized).unwrap();
        let policy = doc.get("policy").unwrap();
        let rpol_files = policy.get("rpol_files").unwrap().as_array().unwrap();

        let expected_prefix = std::path::absolute(&symlink_dir).unwrap();
        let expected_prefix_str = expected_prefix.to_str().unwrap();

        assert!(
            rpol_files[0]
                .as_str()
                .unwrap()
                .starts_with(expected_prefix_str),
            "expected prefix {expected_prefix_str}, got {}",
            rpol_files[0].as_str().unwrap()
        );
        assert!(
            !rpol_files[0].as_str().unwrap().contains("gen-1"),
            "path must not dereference the symlink to gen-1: {}",
            rpol_files[0].as_str().unwrap()
        );
        assert_eq!(
            rpol_files[0].as_str().unwrap(),
            expected_prefix.join("policy/ixp.rpol").to_str().unwrap()
        );
        let datasets = policy.get("datasets").unwrap().as_table().unwrap();
        assert_eq!(
            datasets["client-origins"]["path"].as_str().unwrap(),
            expected_prefix
                .join("datasets/client-origins.list")
                .to_str()
                .unwrap()
        );
    }
    #[test]
    fn normalize_candidate_paths_leaves_invalid_toml_untouched() {
        let path = std::path::Path::new("some/path.toml");
        let raw = "not valid toml ::: [[]]";
        let normalized = normalize_candidate_paths(raw, path).unwrap();
        assert_eq!(normalized, raw);
    }

    #[test]
    fn reload_timeout_error_distinguishes_signalled_from_unsignalled() {
        let sent = reload_timeout_error(Duration::from_secs(7), true);
        assert_eq!(
            sent.to_string(),
            "SIGHUP was sent but no reload settled within 7s; the reload may still be \
             running: check rbgp config last-reload"
        );
        let unsent = reload_timeout_error(Duration::from_secs(7), false);
        assert_eq!(
            unsent.to_string(),
            "timed out after 7s before SIGHUP was sent; nothing was signalled"
        );
    }

    #[tokio::test]
    async fn same_daemon_reports_an_exited_process() {
        let process = LocalProcess::capture_for_test(std::process::id()).unwrap();
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        connection.set_local_process_for_test(None);
        let err = same_daemon(&connection, process).unwrap_err();
        assert!(
            matches!(&err, CliError::Rpc(message)
                if message == "the daemon exited while waiting; reload outcome unknown"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn rollback_rejects_too_large_confirm_timeout_and_prints_human_receipt() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let err = rollback(
            connection.clone(),
            "",
            RollbackOptions {
                index: 1,
                expected_runtime_snapshot_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: Some("rollback-1"),
                confirm_timeout_seconds: Some(MAX_CONFIRM_TIMEOUT_SECONDS + 1),
            },
            true,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, CliError::Argument(message)
                if message == "--confirm-timeout must be <= 86400"),
            "{err:?}"
        );
        assert_eq!(server.state.config_rollback_calls.load(Ordering::SeqCst), 0);

        let code = rollback(
            connection,
            "",
            RollbackOptions {
                index: 1,
                expected_runtime_snapshot_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: Some("rollback-1"),
                confirm_timeout_seconds: Some(120),
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(server.state.config_rollback_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn apply_human_reports_unspecified_status_before_failing_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.toml");
        std::fs::write(&path, "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n").unwrap();
        let server = spawn_mock_server(None).await;
        server
            .state
            .config_apply_status
            .store(999, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let err = apply(
            connection,
            "",
            ApplyOptions {
                from_file: path.to_str().unwrap(),
                expected_runtime_snapshot_token: "kv1:old:1",
                plan_token: None,
                client_request_id: None,
                comment: None,
                confirm_id: None,
                confirm_timeout_seconds: None,
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("daemon returned an invalid config transaction status 999"),
            "{err}"
        );
    }
}
