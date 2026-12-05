//! `warpgate-agent`: the command-line client for Warpgate agent accounts.
//!
//! An agent can identify itself, list the targets it may request, file a
//! time-boxed request with a reason, wait for a human's decision, activate an
//! approved request and run one command over SSH with the resulting ticket.
//! It can also file reports (periodic checks, vulnerability investigations,
//! work logs) that Warpgate keeps. See docs/agent-accounts.md.

mod api;
mod config;
mod error;
mod secret;
mod ssh;

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;

use crate::api::{Client, Grant, NewReport, Operations, Report, Ticket, TicketRequest};
use crate::error::{AgentError, ErrorKind, Result};

const MAX_DURATION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const FIRST_POLL: Duration = Duration::from_secs(2);
const MAX_POLL: Duration = Duration::from_secs(30);
/// The gateway's limits (`MAX_REPORT_BODY_BYTES`, `MAX_REPORT_BODY_JSON_BYTES`
/// in `warpgate_common::agent_policy`), checked here first with the same
/// measure, so a body the gateway would refuse is refused before anything is
/// sent, and one it accepts always fits its request size limit.
const MAX_REPORT_BODY_BYTES: usize = 32 * 1024;
const MAX_REPORT_BODY_JSON_BYTES: usize = 48 * 1024;

/// Same as `warpgate_common::agent_policy::json_string_bytes`.
fn json_string_bytes(s: &str) -> usize {
    s.chars()
        .map(|c| match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum()
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ReportKindArg {
    PeriodicCheck,
    Vulnerability,
    WorkLog,
}

impl ReportKindArg {
    const fn api_name(self) -> &'static str {
        match self {
            Self::PeriodicCheck => "periodic_check",
            Self::Vulnerability => "vulnerability",
            Self::WorkLog => "work_log",
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityArg {
    const fn api_name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "warpgate-agent",
    version,
    about = "Request and use time-boxed access through a Warpgate gateway as an agent account",
    arg_required_else_help = true,
    after_help = "Typical flow:\n  \
                  warpgate-agent targets\n  \
                  warpgate-agent request <target> --duration 10m --reason \"<why>\"\n  \
                  warpgate-agent wait <request-id>\n  \
                  warpgate-agent activate <request-id> --secret-file <path>\n\n\
                  In one step (request, wait, activate, run one command):\n  \
                  warpgate-agent ssh <target> --reason \"<why>\" -- <command>\n\n\
                  On a target with named operations, `warpgate-agent ops <target>` lists what runs \
                  with any ticket and what needs a ticket that grants it (--bundle or --operation \
                  on `request` and `ssh`; a human approves each such request).\n\n\
                  Configuration comes from WARPGATE_AGENT_* environment variables and an optional \
                  KEY=VALUE file (--config, WARPGATE_AGENT_CONFIG or ~/.config/warpgate-agent/config). \
                  The credential is read from WARPGATE_AGENT_TOKEN_FILE (mode 0600) or WARPGATE_AGENT_TOKEN, \
                  never from the command line."
)]
struct Cli {
    /// Machine-readable output: one JSON object with a stable shape
    #[arg(long, global = true)]
    json: bool,

    /// KEY=VALUE configuration file (not for the credential)
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Show which agent the configured credential belongs to
    #[command(after_help = "Example:\n  warpgate-agent whoami")]
    Whoami,
    /// List the targets this agent may request
    #[command(after_help = "Example:\n  warpgate-agent targets --json")]
    Targets,
    /// List what you may run or request on a target with named operations
    #[command(
        after_help = "Operations marked `standing` run with any ticket for the target. \
                            Anything else needs a ticket that grants it: request one of the \
                            listed bundles (--bundle), or the one operation with all its \
                            arguments (--operation). A human approves every such request. \
                            A bundle line `op param=a,b` allows only those values; a parameter \
                            not listed takes any value of its type.\n\n\
                            Example:\n  warpgate-agent ops <target> --json"
    )]
    Ops { target: String },
    /// List this agent's recent requests
    #[command(after_help = "Example:\n  warpgate-agent requests")]
    Requests,
    /// Ask for time-boxed access to a target
    #[command(after_help = "Examples:\n  \
                      warpgate-agent request <target> --duration 10m --reason \"<why>\"\n  \
                      warpgate-agent request <target> --duration 30m --reason \"<why>\" --bundle <bundle>\n  \
                      warpgate-agent request <target> --duration 10m --reason \"<why>\" \
                      --operation \"upgrade-package package=nginx\"")]
    Request {
        target: String,
        /// How long the ticket should last, e.g. 10m, 1h
        #[arg(long, value_parser = parse_duration)]
        duration: Duration,
        /// Why the access is needed; shown to the human who approves
        #[arg(long)]
        reason: String,
        /// Also grant this bundle of the target's operations for the ticket's
        /// lifetime (see `ops`). Always waits for a human
        #[arg(long, conflicts_with = "operation")]
        bundle: Option<String>,
        /// Also grant this one operation, with every argument fixed
        /// ("name key=value ..."), for the ticket's lifetime. Always waits for
        /// a human
        #[arg(long)]
        operation: Option<String>,
    },
    /// Show the status of a request
    #[command(after_help = "Example:\n  warpgate-agent status <request-id>")]
    Status { request: String },
    /// Wait until a human approves or denies a request
    #[command(after_help = "Example:\n  warpgate-agent wait <request-id> --timeout 30m")]
    Wait {
        request: String,
        /// Give up after this long
        #[arg(long, value_parser = parse_duration, default_value = "15m")]
        timeout: Duration,
    },
    /// Turn an approved request into a ticket and store its secret in a new file
    #[command(after_help = "Example:\n  warpgate-agent activate <request-id> --secret-file <path>")]
    Activate {
        request: String,
        /// New file (created with mode 0600) for the ticket secret. The secret
        /// is never printed: standard output tends to end up in logs.
        #[arg(long, value_name = "PATH")]
        secret_file: PathBuf,
    },
    /// File a report with Warpgate. The body is read from a file or stdin and
    /// stays in Warpgate: chat notifications carry only the title and severity
    #[command(after_help = "Examples:\n  \
                            warpgate-agent report --kind work-log --severity info \
                            --title \"<title>\" --body-file <path>\n  \
                            <command> | warpgate-agent report --kind periodic-check \
                            --severity low --title \"<title>\" --body-file - --target <target>")]
    Report {
        #[arg(long, value_enum)]
        kind: ReportKindArg,
        #[arg(long, value_enum)]
        severity: SeverityArg,
        /// One line, at most 200 characters
        #[arg(long)]
        title: String,
        /// File with the plain-text body (at most 32 KiB); `-` reads stdin
        #[arg(long, value_name = "PATH")]
        body_file: PathBuf,
        /// A target this agent may request that the report is about
        #[arg(long)]
        target: Option<String>,
        /// One of this agent's requests that the report is about
        #[arg(long)]
        request: Option<String>,
        /// One of this agent's sessions that the report is about
        #[arg(long)]
        session: Option<String>,
    },
    /// List this agent's recent reports (without bodies)
    #[command(after_help = "Example:\n  warpgate-agent reports")]
    Reports,
    /// Request, wait, activate, and run one command on an SSH target
    #[command(after_help = "Examples:\n  \
                            warpgate-agent ssh <target> --duration 10m --reason \"<why>\" -- <command>\n  \
                            warpgate-agent ssh <target> --request <request-id> -- <command>\n  \
                            warpgate-agent ssh <target> --bundle <bundle> --duration 30m \
                            --reason \"<why>\" -- <operation> <key=value>...\n\n\
                            With --bundle or --operation the new request waits for a human, \
                            and the ticket grants those operations only for its lifetime.")]
    Ssh {
        target: String,
        /// How long the ticket should last
        #[arg(long, value_parser = parse_duration, default_value = "10m")]
        duration: Duration,
        /// Why the access is needed (required unless --request is given)
        #[arg(long, required_unless_present = "request")]
        reason: Option<String>,
        /// Use this approved request instead of filing a new one
        #[arg(long)]
        request: Option<String>,
        /// File the new request for this bundle of the target's operations
        #[arg(long, conflicts_with_all = ["operation", "request"])]
        bundle: Option<String>,
        /// File the new request for this one operation with every argument
        /// fixed ("name key=value ...")
        #[arg(long, conflicts_with = "request")]
        operation: Option<String>,
        /// How long to wait for a human's approval
        #[arg(long, value_parser = parse_duration, default_value = "15m")]
        timeout: Duration,
        /// The command to run on the target
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
}

/// Reads at most one byte more than the limit, so a huge input is not
/// buffered just to be refused.
fn read_report_body(path: &PathBuf) -> Result<String> {
    let mut bytes = Vec::new();
    let limit = (MAX_REPORT_BODY_BYTES as u64) + 1;
    let read = if path.as_os_str() == "-" {
        std::io::stdin().lock().take(limit).read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut bytes))
    };
    read.map_err(|e| {
        AgentError::new(
            ErrorKind::Rejected,
            format!("cannot read the report body from {}: {e}", path.display()),
        )
    })?;
    if bytes.len() > MAX_REPORT_BODY_BYTES {
        return Err(AgentError::new(
            ErrorKind::Rejected,
            format!("the report body is larger than {MAX_REPORT_BODY_BYTES} bytes"),
        )
        .hint("shorten it, or split it into several reports"));
    }
    let body = String::from_utf8(bytes)
        .map_err(|_| AgentError::new(ErrorKind::Rejected, "the report body is not UTF-8 text"))?;
    if json_string_bytes(&body) > MAX_REPORT_BODY_JSON_BYTES {
        return Err(AgentError::new(
            ErrorKind::Rejected,
            format!(
                "the report body is larger than {MAX_REPORT_BODY_JSON_BYTES} bytes once JSON-encoded (control characters, such as terminal colour codes, take up to six bytes each)"
            ),
        )
        .hint("strip terminal escape codes, shorten it, or split it into several reports"));
    }
    Ok(body)
}

fn describe_report(report: &Report) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}",
        report.id,
        report.kind.as_deref().unwrap_or("?"),
        report.severity.as_deref().unwrap_or("?"),
        report.created,
        report
            .title
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
    )
}

fn parse_duration(text: &str) -> std::result::Result<Duration, String> {
    let duration = humantime::parse_duration(text).map_err(|e| e.to_string())?;
    if duration.is_zero() {
        return Err("must be longer than zero".into());
    }
    if duration > MAX_DURATION {
        return Err("must be at most 7 days".into());
    }
    Ok(duration)
}

/// Prints a result. JSON goes to `stdout` except for `ssh`, whose stdout
/// belongs to the remote command.
struct Output {
    json: bool,
    json_to_stderr: bool,
}

/// Writes one line. A closed pipe (`warpgate-agent targets | head`) ends
/// output quietly instead of panicking as `println!` would.
fn write_line(to_stderr: bool, text: &str) {
    let result = if to_stderr {
        writeln!(std::io::stderr().lock(), "{text}")
    } else {
        writeln!(std::io::stdout().lock(), "{text}")
    };
    // A failed write (closed pipe, full disk) has nowhere left to be reported
    let _ = result;
}

impl Output {
    fn success(&self, data: &impl Serialize, human: impl FnOnce() -> String) {
        if self.json {
            self.emit_json(&json!({"ok": true, "data": data}));
        } else {
            let text = human();
            if !text.is_empty() {
                write_line(false, &text);
            }
        }
    }

    fn failure(&self, error: &AgentError) {
        if self.json {
            self.emit_json(&json!({"ok": false, "error": error}));
        } else {
            write_line(true, &format!("error: {error}"));
        }
    }

    fn emit_json(&self, value: &serde_json::Value) {
        write_line(self.json_to_stderr, &value.to_string());
    }

    /// Progress for humans; silent in JSON mode.
    fn progress(&self, text: &str) {
        if !self.json {
            write_line(true, text);
        }
    }
}

fn grant_arg(bundle: Option<String>, operation: Option<String>) -> Option<Grant> {
    bundle
        .map(Grant::Bundle)
        .or_else(|| operation.map(Grant::Operation))
}

fn describe_operations(listing: &Operations) -> String {
    let mut lines = vec![];
    for op in &listing.operations {
        let params: Vec<String> = op
            .params
            .iter()
            .map(|p| format!("{}=<{}>", p.name, p.r#type))
            .collect();
        lines.push(format!(
            "{}\t{}\t{}\t{}",
            if op.standing { "standing" } else { "ticket" },
            op.class,
            [op.name.clone()]
                .into_iter()
                .chain(params)
                .collect::<Vec<_>>()
                .join(" "),
            op.description
        ));
    }
    for bundle in &listing.bundles {
        lines.push(format!(
            "bundle {}\tmax {}s\t{}",
            bundle.name, bundle.max_duration_seconds, bundle.description
        ));
        for op in &bundle.operations {
            lines.push(format!("  {op}"));
        }
    }
    if lines.is_empty() {
        "no operations on this target".into()
    } else {
        lines.join("\n")
    }
}

fn describe(request: &TicketRequest) -> String {
    let mut text = format!(
        "request {} for {}: {}",
        request.id, request.target, request.status
    );
    if let Some(bundle) = &request.bundle {
        text.push_str(&format!(" (bundle {bundle})"));
    } else if let Some(operation) = request.operations.first() {
        text.push_str(&format!(" (operation {operation})"));
    }
    if let Some(reason) = &request.deny_reason {
        text.push_str(&format!(" ({reason})"));
    }
    text
}

fn pending_hint(id: &str) -> String {
    format!(
        "a human must approve request {id} in the Warpgate admin UI; run `warpgate-agent wait {id}` to keep waiting"
    )
}

/// What a request's status means for the caller.
fn settled(request: &TicketRequest) -> Option<Result<()>> {
    match request.status.as_str() {
        "pending" => None,
        "approved" => Some(Ok(())),
        "activated" => Some(Err(AgentError::new(
            ErrorKind::Expired,
            format!("request {} was already activated", request.id),
        )
        .hint("file a new request")
        .request(&request.id))),
        "denied" => Some(Err(AgentError::new(
            ErrorKind::Denied,
            format!(
                "request {} was denied{}",
                request.id,
                request
                    .deny_reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            ),
        )
        .hint("do not retry the same request; ask the approver or file a different one")
        .request(&request.id))),
        other => Some(Err(AgentError::new(
            ErrorKind::Server,
            format!("request {} has an unknown status {other:?}", request.id),
        ))),
    }
}

/// Polls with exponential backoff (2 s to 30 s) until the request is decided.
/// Transient network errors are retried until the deadline.
async fn wait_for_decision(
    client: &Client,
    id: &str,
    timeout: Duration,
    out: &Output,
) -> Result<TicketRequest> {
    let deadline = Instant::now() + timeout;
    let mut delay = FIRST_POLL;
    let mut announced = false;
    loop {
        match client.request(id).await {
            Ok(request) => match settled(&request) {
                Some(Ok(())) => return Ok(request),
                Some(Err(error)) => return Err(error),
                None if !announced => {
                    out.progress(&format!(
                        "pending approval: {}; waiting up to {}",
                        pending_hint(id),
                        humantime::format_duration(timeout)
                    ));
                    announced = true;
                }
                None => {}
            },
            Err(error) if error.kind == ErrorKind::Network => {
                out.progress(&format!("gateway unreachable, retrying: {}", error.message));
            }
            Err(error) => return Err(error),
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(AgentError::new(
                ErrorKind::Timeout,
                format!(
                    "request {id} is still pending after {}",
                    humantime::format_duration(timeout)
                ),
            )
            .hint(pending_hint(id))
            .request(id));
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = (delay * 3 / 2).min(MAX_POLL);
    }
}

/// The ticket secret goes to a file only. Standard output (`-`) is refused:
/// it tends to end up in shell history, CI logs and agent transcripts.
fn check_secret_destination(path: &std::path::Path) -> Result<()> {
    if path.as_os_str() == "-" {
        return Err(AgentError::new(
            ErrorKind::Rejected,
            "the ticket secret is only written to a file, never to standard output",
        )
        .hint("pass --secret-file with the path of a new file"));
    }
    Ok(())
}

/// What `activate` reports: everything about the ticket except its secret.
fn activation_summary(
    ticket: &Ticket,
    secret_file: &std::path::Path,
) -> (serde_json::Value, String) {
    let data = json!({
        "request": ticket.request,
        "target_kind": ticket.target_kind,
        "expires_at": ticket.expires_at,
        "uses_left": ticket.uses_left,
        "secret_file": secret_file,
    });
    let text = format!(
        "ticket for {} written to {} (expires {}, uses left {})",
        ticket.request.target,
        secret_file.display(),
        ticket.expires_at.as_deref().unwrap_or("never"),
        ticket
            .uses_left
            .map_or_else(|| "unlimited".into(), |u| u.to_string())
    );
    (data, text)
}

/// What `ssh --json` reports on standard error, without the ticket secret.
/// It takes the request and expiry only, so the secret cannot be put in.
fn ssh_summary(request: &TicketRequest, expires_at: Option<&str>, status: u8) -> serde_json::Value {
    json!({
        "ok": status == 0,
        "data": {
            "request": request,
            "remote_exit_status": status,
            "ticket_expires_at": expires_at,
        }
    })
}

/// A new, empty mode-0600 file reserved for a ticket secret *before* the
/// one-time activation, so that a path that exists or cannot be written is
/// found while the secret can still be collected later. Unless the secret is
/// stored in full, the file is removed again: no empty or partial file stays.
struct SecretFile {
    path: PathBuf,
    file: Option<std::fs::File>,
    stored: bool,
}

impl SecretFile {
    fn create(path: &std::path::Path) -> Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                AgentError::config(format!("cannot create {}: {e}", path.display()))
                    .hint("choose a new path in a directory you can write")
            })?;
        Ok(Self {
            path: path.to_path_buf(),
            file: Some(file),
            stored: false,
        })
    }

    fn store(mut self, secret: &secret::Secret) -> Result<()> {
        let path = self.path.clone();
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| AgentError::config(format!("cannot write {}", path.display())))?;
        file.write_all(secret.expose().as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| AgentError::config(format!("cannot write {}: {e}", path.display())))?;
        self.stored = true;
        Ok(())
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.stored {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn run(cli: Cli, out: &Output) -> Result<u8> {
    let env = config::environment();
    let settings = config::load_settings(cli.config.as_deref(), &env)?;
    let config = config::build(&settings)?;
    let client = Client::new(&config)?;

    match cli.command {
        Command::Whoami => {
            let identity = client.whoami().await?;
            let fingerprints: Vec<String> = config
                .ssh_host_keys
                .iter()
                .map(ssh::HostKey::fingerprint)
                .collect();
            out.success(
                &json!({"agent": identity, "gateway_ssh_host_key_fingerprints": fingerprints}),
                || {
                    let mut text = format!(
                        "{} ({})\ncredential {} expires {}",
                        identity.username,
                        identity.id,
                        identity.credential.label,
                        identity.credential.expires_at
                    );
                    for fp in &fingerprints {
                        text.push_str(&format!("\npinned gateway host key {fp}"));
                    }
                    text
                },
            );
        }
        Command::Targets => {
            let targets = client.targets().await?;
            out.success(&targets, || {
                if targets.is_empty() {
                    return "no targets: ask an administrator to give this agent an access role"
                        .into();
                }
                targets
                    .iter()
                    .map(|t| {
                        format!(
                            "{}\t{}\t{}\t{}",
                            t.name,
                            t.kind,
                            t.max_duration_seconds
                                .map_or_else(|| "no limit".into(), |s| format!("max {s}s")),
                            if t.requires_approval {
                                "human approval"
                            } else {
                                "auto-approved"
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Command::Ops { target } => {
            let listing = client.operations(&target).await?;
            out.success(&listing, || describe_operations(&listing));
        }
        Command::Requests => {
            let requests = client.requests().await?;
            out.success(&requests, || {
                requests.iter().map(describe).collect::<Vec<_>>().join("\n")
            });
        }
        Command::Request {
            target,
            duration,
            reason,
            bundle,
            operation,
        } => {
            let grant = grant_arg(bundle, operation);
            let request = client
                .create_request(&target, duration, &reason, grant.as_ref())
                .await?;
            out.success(&request, || {
                let mut text = describe(&request);
                if request.status == "pending" {
                    text.push_str(&format!("\nnext: {}", pending_hint(&request.id)));
                } else if request.status == "approved" {
                    text.push_str(&format!(
                        "\nnext: warpgate-agent ssh {} --request {} -- <command>",
                        request.target, request.id
                    ));
                }
                text
            });
        }
        Command::Status { request } => {
            let request = client.request(&request).await?;
            out.success(&request, || describe(&request));
        }
        Command::Wait { request, timeout } => {
            let request = wait_for_decision(&client, &request, timeout, out).await?;
            out.success(&request, || describe(&request));
        }
        Command::Activate {
            request,
            secret_file,
        } => {
            // Refused before activating: activation hands the secret out once
            check_secret_destination(&secret_file)?;
            // The file exists before the server hands out the secret; on any
            // failure below it is removed again
            let reserved = SecretFile::create(&secret_file)?;
            let ticket = client.activate(&request).await?;
            reserved.store(&ticket.secret)?;
            let (data, text) = activation_summary(&ticket, &secret_file);
            out.success(&data, || text);
        }
        Command::Report {
            kind,
            severity,
            title,
            body_file,
            target,
            request,
            session,
        } => {
            let body = read_report_body(&body_file)?;
            let report = client
                .submit_report(&NewReport {
                    kind: kind.api_name(),
                    severity: severity.api_name(),
                    title: &title,
                    body: &body,
                    target: target.as_deref(),
                    ticket_request_id: request.as_deref(),
                    session_id: session.as_deref(),
                })
                .await?;
            out.success(&report, || {
                format!("filed report {}", describe_report(&report))
            });
        }
        Command::Reports => {
            let reports = client.reports().await?;
            out.success(&reports, || {
                reports
                    .iter()
                    .map(describe_report)
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Command::Ssh {
            target,
            duration,
            reason,
            request,
            bundle,
            operation,
            timeout,
            command,
        } => {
            let grant = grant_arg(bundle, operation);
            if config.ssh_host_keys.is_empty() {
                return Err(AgentError::config("the gateway SSH host key is not configured").hint(
                    "set WARPGATE_AGENT_SSH_HOST_KEY to the gateway's public host key (Warpgate admin UI → SSH keys)",
                ));
            }
            let request = match request {
                Some(id) => client.request(&id).await?,
                None => {
                    let reason = reason.unwrap_or_default();
                    client
                        .create_request(&target, duration, &reason, grant.as_ref())
                        .await?
                }
            };
            if request.target != target {
                return Err(AgentError::new(
                    ErrorKind::NotAllowed,
                    format!(
                        "request {} is for {}, not {target}",
                        request.id, request.target
                    ),
                ));
            }
            let request = match settled(&request) {
                Some(Ok(())) => request,
                Some(Err(error)) => return Err(error),
                None => wait_for_decision(&client, &request.id, timeout, out).await?,
            };
            // Checked before activating, which spends the approval
            let kind = client
                .targets()
                .await?
                .into_iter()
                .find(|t| t.name == request.target)
                .map(|t| t.kind);
            if kind.as_deref() != Some("Ssh") {
                return Err(AgentError::new(
                    ErrorKind::NotAllowed,
                    format!("{target} is not an SSH target this agent may use"),
                )
                .request(&request.id));
            }
            let ticket = client.activate(&request.id).await?;
            if ticket.target_kind != "Ssh" {
                return Err(AgentError::new(
                    ErrorKind::NotAllowed,
                    format!("{target} is not an SSH target"),
                )
                .request(&request.id));
            }
            let session = ssh::Session::prepare(
                &config.ssh_host,
                config.ssh_port,
                &config.ssh_host_keys,
                &ticket.secret,
            )?;
            drop(ticket.secret);
            let status = ssh::run(ssh::command(&config.ssh_program, &session, &command)?)
                .map_err(|e| e.request(&request.id))?;
            drop(session);
            if out.json {
                out.emit_json(&ssh_summary(
                    &ticket.request,
                    ticket.expires_at.as_deref(),
                    status,
                ));
            }
            return Ok(status);
        }
    }
    Ok(0)
}

fn main() -> ExitCode {
    if std::env::var_os(ssh::ASKPASS_ENV).is_some() {
        return ssh::askpass_main();
    }
    let cli = Cli::parse();
    let out = Output {
        json: cli.json,
        json_to_stderr: matches!(cli.command, Command::Ssh { .. }),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            out.failure(&AgentError::config(format!("cannot start: {e}")));
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run(cli, &out)) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            out.failure(&error);
            ExitCode::from(error.exit_code)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn request(status: &str) -> TicketRequest {
        TicketRequest {
            id: "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b".into(),
            target: "db".into(),
            status: status.into(),
            duration_seconds: Some(600),
            reason: "r".into(),
            created: "c".into(),
            resolved_at: None,
            deny_reason: Some("no".into()),
            bundle: None,
            operations: Vec::new(),
        }
    }

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    /// The help `warpgate-agent <args> --help` prints
    fn help_of(args: &[&str]) -> String {
        let argv = ["warpgate-agent"]
            .iter()
            .chain(args)
            .chain(&["--help"])
            .copied()
            .collect::<Vec<_>>();
        let error = Cli::try_parse_from(argv).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
        error.render().to_string()
    }

    #[test]
    fn the_help_shows_examples() {
        let top = help_of(&[]);
        for line in [
            "warpgate-agent targets",
            "warpgate-agent request <target> --duration 10m --reason \"<why>\"",
            "warpgate-agent wait <request-id>",
            "warpgate-agent activate <request-id> --secret-file <path>",
            "warpgate-agent ssh <target> --reason \"<why>\" -- <command>",
        ] {
            assert!(top.contains(line), "{line:?} missing from:\n{top}");
        }
        for command in [
            "whoami", "targets", "requests", "request", "status", "wait", "activate", "report",
            "reports", "ssh",
        ] {
            let help = help_of(&[command]);
            let example = format!("warpgate-agent {command}");
            assert!(
                help.lines()
                    .map(str::trim)
                    .any(|line| line == example || line.starts_with(&format!("{example} "))),
                "no example for {command}:\n{help}"
            );
        }
    }

    #[test]
    fn no_arguments_print_the_help() {
        let error = Cli::try_parse_from(["warpgate-agent"]).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        assert!(error.render().to_string().contains("Typical flow:"));
    }

    const TICKET_SECRET: &str = "wgticket-0123456789abcdef-SECRET";

    fn ticket() -> Ticket {
        serde_json::from_value(json!({
            "request": {
                "id": "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b", "target": "db", "status": "activated",
                "duration_seconds": 600, "reason": "r", "created": "c", "resolved_at": null, "deny_reason": null
            },
            "target_kind": "Ssh",
            "secret": TICKET_SECRET,
            "expires_at": "2026-12-02T10:00:00Z",
            "uses_left": 1
        }))
        .unwrap()
    }

    /// The secret reaches nothing the CLI prints: not the JSON or text
    /// summaries, not `ssh --json`, not debug output, not error messages.
    #[test]
    fn the_ticket_secret_is_never_printed() {
        let ticket = ticket();
        assert_eq!(ticket.secret.expose(), TICKET_SECRET);
        let path = PathBuf::from("/tmp/ticket");
        let (data, text) = activation_summary(&ticket, &path);
        let json_output = json!({"ok": true, "data": data}).to_string();
        for printed in [
            json_output,
            text,
            ssh_summary(&ticket.request, ticket.expires_at.as_deref(), 0).to_string(),
            format!("{ticket:?}"),
        ] {
            assert!(!printed.contains(TICKET_SECRET), "{printed}");
            assert!(!printed.contains("SECRET"), "{printed}");
        }
        // Errors carry what the gateway said, never the secret
        let error =
            api::error_for_status(reqwest::StatusCode::CONFLICT, "already activated".into());
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains(TICKET_SECRET)
        );
    }

    #[test]
    fn the_secret_goes_to_a_file_only() {
        let refused = check_secret_destination(std::path::Path::new("-")).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Rejected);
        assert_eq!(refused.exit_code, 11);
        assert!(check_secret_destination(std::path::Path::new("./ticket")).is_ok());
    }

    #[test]
    fn report_parsing() {
        let cli = Cli::try_parse_from([
            "warpgate-agent",
            "report",
            "--kind",
            "periodic-check",
            "--severity",
            "high",
            "--title",
            "disk 91%",
            "--body-file",
            "-",
        ])
        .unwrap();
        let Command::Report { kind, severity, .. } = cli.command else {
            panic!()
        };
        assert_eq!(kind.api_name(), "periodic_check");
        assert_eq!(severity.api_name(), "high");
        // The body never comes from the command line.
        assert!(
            Cli::try_parse_from([
                "warpgate-agent",
                "report",
                "--kind",
                "work-log",
                "--severity",
                "info",
                "--title",
                "t",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "warpgate-agent",
                "report",
                "--kind",
                "unknown",
                "--severity",
                "info",
                "--title",
                "t",
                "--body-file",
                "-",
            ])
            .is_err()
        );
    }

    #[test]
    fn report_body_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("body.txt");
        std::fs::write(&path, "x".repeat(MAX_REPORT_BODY_BYTES)).unwrap();
        assert_eq!(
            read_report_body(&path).unwrap().len(),
            MAX_REPORT_BODY_BYTES
        );
        std::fs::write(&path, "x".repeat(MAX_REPORT_BODY_BYTES + 1)).unwrap();
        assert_eq!(
            read_report_body(&path).unwrap_err().kind,
            ErrorKind::Rejected
        );
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert_eq!(
            read_report_body(&path).unwrap_err().kind,
            ErrorKind::Rejected
        );
        assert!(read_report_body(&dir.path().join("missing")).is_err());
        // Within 32 KiB but too long on the wire: refused here, not by a 413
        std::fs::write(&path, "\u{1b}[0m".repeat(MAX_REPORT_BODY_BYTES / 4)).unwrap();
        assert_eq!(
            read_report_body(&path).unwrap_err().kind,
            ErrorKind::Rejected
        );
    }

    #[test]
    fn report_json_measure_matches_serde_json() {
        for s in [
            "plain",
            "q\"\\",
            "\n\r\t\u{8}\u{c}",
            "\u{0}\u{1b}[31m\u{1f}\u{7f}",
            "日本語 😀 \u{2028}",
        ] {
            assert_eq!(
                json_string_bytes(s),
                serde_json::to_string(s).unwrap().len() - 2,
                "{s:?}"
            );
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10m"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_duration("1h 30m"), Ok(Duration::from_secs(5400)));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("8d").is_err());
        assert!(parse_duration("ten minutes").is_err());
    }

    #[test]
    fn parsing() {
        let cli = Cli::try_parse_from([
            "warpgate-agent",
            "--json",
            "ssh",
            "db",
            "--reason",
            "check disk",
            "--",
            "df",
            "-h",
        ])
        .unwrap();
        assert!(cli.json);
        let Command::Ssh {
            command, duration, ..
        } = cli.command
        else {
            panic!()
        };
        assert_eq!(command, ["df", "-h"]);
        assert_eq!(duration, Duration::from_secs(600));

        // A reason or an existing request is required, and a command.
        assert!(Cli::try_parse_from(["warpgate-agent", "ssh", "db", "--", "df"]).is_err());
        assert!(Cli::try_parse_from(["warpgate-agent", "ssh", "db", "--reason", "r"]).is_err());
        assert!(
            Cli::try_parse_from([
                "warpgate-agent",
                "ssh",
                "db",
                "--request",
                "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b",
                "--",
                "df"
            ])
            .is_ok()
        );
        // No flag takes the credential.
        assert!(Cli::try_parse_from(["warpgate-agent", "--token", "x", "whoami"]).is_err());
        assert!(Cli::try_parse_from(["warpgate-agent", "activate", "x"]).is_err());
    }

    #[test]
    fn decisions() {
        assert!(settled(&request("pending")).is_none());
        assert!(matches!(settled(&request("approved")), Some(Ok(()))));
        let denied = settled(&request("denied")).unwrap().unwrap_err();
        assert_eq!(denied.kind, ErrorKind::Denied);
        assert!(denied.message.contains("no"));
        assert_eq!(
            settled(&request("activated")).unwrap().unwrap_err().kind,
            ErrorKind::Expired
        );
        assert_eq!(
            settled(&request("weird")).unwrap().unwrap_err().kind,
            ErrorKind::Server
        );
    }

    #[test]
    fn secret_file_is_private_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ticket");
        let secret = secret::Secret::new("abc".into());
        SecretFile::create(&path).unwrap().store(&secret).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "abc");
        // An existing path is refused before anything is activated
        assert!(SecretFile::create(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "abc");
    }

    #[test]
    fn a_reserved_file_is_removed_unless_the_secret_was_stored() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // Activation failed after the file was reserved
        let path = dir.path().join("ticket");
        drop(SecretFile::create(&path).unwrap());
        assert!(!path.exists());
        // A directory without write permission is found before activation
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(SecretFile::create(&locked.join("ticket")).is_err());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
