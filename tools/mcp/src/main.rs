//! stdio entry point for the read-only rustbgpd MCP server.
//!
//! In normal server mode, stdout carries only newline-delimited JSON-RPC;
//! every log line goes to stderr. `tests/stdio_e2e.rs` checks this protocol
//! stream. The `--print-config` and `--help` modes intentionally print their
//! own output and exit without starting the server.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::path::PathBuf;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{CommandFactory, Parser};
use rmcp::ServiceExt;
use rustbgpd_mcp::{
    BearerInterceptor, RustbgpdMcp, TlsOptions, load_bearer_authorization, parse_daemon_endpoint,
    print_config,
};
use tonic::service::interceptor::InterceptedService;

const RENAMED_FLAGS: [(&str, &str); 5] = [
    ("--grpc-tls-ca-file", "--tls-ca"),
    ("--grpc-tls-cert-file", "--tls-cert"),
    ("--grpc-tls-key-file", "--tls-key"),
    ("--grpc-tls-server-name", "--tls-server-name"),
    ("--grpc-token-file", "--token-file"),
];

fn usage_error(error: &clap::Error) -> ! {
    if error.kind() == ErrorKind::UnknownArgument
        && let Some(ContextValue::String(arg)) = error.get(ContextKind::InvalidArg)
    {
        let flag = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        if let Some((old, new)) = RENAMED_FLAGS.iter().find(|(old, _)| *old == flag) {
            Args::command()
                .error(
                    ErrorKind::UnknownArgument,
                    format!("`{old}` was renamed to `{new}`"),
                )
                .exit();
        }
    }
    error.exit()
}

#[derive(Parser, Debug)]
#[command(
    name = "rustbgpd-mcp",
    about = "Read-only MCP server over a running rustbgpd's gRPC explain surfaces",
    long_about = "Speaks MCP over stdio and answers from one daemon's live explain RPCs. \
                  Intended to run on the operator's workstation, spawned by an MCP host, \
                  against a listener capped at `max_tier = \"sensitive_read\"`."
)]
struct Args {
    /// rustbgpd gRPC endpoint: `http://host:port`, `https://host:port`, or
    /// `unix:///absolute/path`.
    #[arg(
        long,
        env = "RUSTBGPD_GRPC_ADDR",
        default_value = "http://127.0.0.1:50051"
    )]
    grpc_addr: String,

    /// File holding the bearer token for gRPC authentication.
    #[arg(long, env = "RUSTBGPD_GRPC_TOKEN_FILE")]
    token_file: Option<PathBuf>,

    #[command(flatten)]
    tls: TlsOptions,

    /// Print paste-ready `mcpServers` JSON for an MCP host and exit. The token
    /// path is rendered as a placeholder; no token value is ever echoed.
    #[arg(long)]
    print_config: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::try_parse().unwrap_or_else(|error| usage_error(&error));
    let endpoint = parse_daemon_endpoint(&args.grpc_addr)?;
    args.tls.validate(&endpoint)?;

    if args.print_config {
        let command = std::env::current_exe().map_or_else(
            |_| "rustbgpd-mcp".to_string(),
            |path| path.display().to_string(),
        );
        println!(
            "{}",
            print_config(
                &command,
                &args.grpc_addr,
                args.token_file.is_some(),
                &args.tls
            )
        );
        return Ok(());
    }

    // stderr, always: stdout is the JSON-RPC channel.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    tracing::info!(grpc_addr = %args.grpc_addr, "connecting to rustbgpd");
    // Lazy so the server can start before the daemon is reachable; the MCP
    // host spawns it at its own convenience and tool calls report the
    // connection failure when it matters.
    let channel = args.tls.channel(&endpoint)?;
    let authorization = load_bearer_authorization(args.token_file.as_deref())?;
    let upstream = InterceptedService::new(channel, BearerInterceptor::new(authorization));

    let service = RustbgpdMcp::new(upstream)
        .serve(rmcp::transport::stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}
