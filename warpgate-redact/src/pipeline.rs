//! A whole run: load, check, read every source once, build the dictionary,
//! redact, gate and publish (or withdraw), then remove anything else from the
//! output directory.
//!
//! Messages produced here name sources, rule positions and error kinds only.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{Config, Input, Source, parse_config};
use crate::core::matcher::{Decision, MIN_ENTRY_LEN, Matcher, decide, fold};
use crate::core::path::{Pat, Seg, pattern_matches};
use crate::core::tree::{Item, Node, Observer, Reason, Redactor, canonical_order};
use crate::core::types::ScalarKind;
use crate::emit::emit;
use crate::fsx::{FsError, Sensitivity, Trust, check_file, read_file};
use crate::parse::parse;
use crate::publish::{OutputDir, marker_name};
use crate::token::MacTokenizer;
use crate::{command, probe};

/// Largest rules file, key file and secret list.
const MAX_CONFIG_BYTES: usize = 1 << 20;

/// How a run is carried out.
#[derive(Clone, Copy, Debug)]
pub struct RunOptions {
    /// Who must own the trusted files.
    pub trust: Trust,
    /// Whether to run the reader self-check (always on in the CLI).
    pub self_check: bool,
    /// The program run for the self-check; `None` means this executable.
    pub probe_program: Option<&'static str>,
}

/// A run that could not proceed at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fatal(pub String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn fatal<T>(message: impl Into<String>) -> Result<T, Fatal> {
    Err(Fatal(message.into()))
}

/// The outcome of a generate run.
#[derive(Debug, Default)]
pub struct Report {
    /// Sources published.
    pub published: Vec<String>,
    /// Sources withdrawn, with the reason.
    pub withdrawn: Vec<(String, String)>,
    /// Set if the run stopped early; everything was withdrawn if possible.
    pub fatal: Option<String>,
}

impl Report {
    /// The process exit status: 0 if all sources were published, 1 if some
    /// were withdrawn, 2 on a fatal error.
    pub const fn exit_code(&self) -> i32 {
        if self.fatal.is_some() {
            2
        } else if self.withdrawn.is_empty() {
            0
        } else {
            1
        }
    }
}

/// Loads and checks the rules file.
pub fn load_rules(path: &Path, options: RunOptions) -> Result<Config, Fatal> {
    let text = read_file(
        path,
        MAX_CONFIG_BYTES,
        Some((options.trust, Sensitivity::Protected)),
    )
    .or_else(|error| fatal(format!("rules file: {error}")))?;
    parse_config(&text).or_else(|error| fatal(format!("rules file: {error}")))
}

fn read_secret_file(path: &Path, options: RunOptions) -> Result<Vec<u8>, FsError> {
    read_file(
        path,
        MAX_CONFIG_BYTES,
        Some((options.trust, Sensitivity::Secret)),
    )
}

fn load_tokenizer(config: &Config, options: RunOptions) -> Result<MacTokenizer, Fatal> {
    let key = read_secret_file(&config.key_file, options)
        .or_else(|error| fatal(format!("key file: {error}")))?;
    MacTokenizer::new(&key).or_else(|_| {
        fatal(format!(
            "key file: must be {} to {} bytes",
            crate::token::MIN_KEY_BYTES,
            crate::token::MAX_KEY_BYTES
        ))
    })
}

/// Reads the secret list: one value per line, empty lines ignored.
fn load_secret_values(config: &Config, options: RunOptions) -> Result<Vec<Vec<u8>>, Fatal> {
    let Some(path) = &config.secret_values_file else {
        return Ok(Vec::new());
    };
    let text =
        read_secret_file(path, options).or_else(|error| fatal(format!("secret list: {error}")))?;
    let mut values = Vec::new();
    for (index, line) in text.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        if line.contains(&b'\r') {
            return fatal(format!("secret list line {}: carriage return", index + 1));
        }
        if fold(line).len() < MIN_ENTRY_LEN {
            return fatal(format!(
                "secret list line {}: shorter than {MIN_ENTRY_LEN} bytes after folding",
                index + 1
            ));
        }
        values.push(line.to_vec());
    }
    Ok(values)
}

fn source_files(config: &Config) -> Vec<PathBuf> {
    config
        .sources
        .iter()
        .filter_map(|source| match &source.input {
            Input::File(path) => Some(path.clone()),
            Input::Command { .. } => None,
        })
        .collect()
}

fn self_check(config: &Config, options: RunOptions) -> Result<(), Fatal> {
    if !options.self_check {
        return Ok(());
    }
    let account =
        probe::lookup(&config.reader).or_else(|error| fatal(format!("self-check: {error}")))?;
    if account.uid == options.trust.owner {
        return fatal("self-check: the reader account is the trusted owner");
    }
    let mut files = source_files(config);
    files.push(config.key_file.clone());
    files.extend(config.secret_values_file.iter().cloned());
    probe::run(options.probe_program, &account, &files, &config.output_dir)
        .or_else(|error| fatal(format!("self-check: {error}")))
}

/// Reads and parses one source.
fn read_source(source: &Source, config: &Config) -> Result<Node, String> {
    let bytes = match &source.input {
        Input::File(path) => read_file(path, config.limits.max_input_bytes, None)
            .map_err(|error| format!("read: {error}"))?,
        Input::Command {
            argv,
            timeout_secs,
            max_output_bytes,
        } => command::run(
            argv,
            Duration::from_secs(*timeout_secs),
            (*max_output_bytes).min(config.limits.max_input_bytes),
        )
        .map_err(|error| format!("command: {error}"))?,
    };
    parse(source.format, &bytes, &config.limits.parse).map_err(|error| format!("parse: {error}"))
}

/// Collects every non-empty, non-null scalar at or below a path matched by
/// `pattern`.
pub fn collect_secrets(node: &Node, pattern: &[Pat]) -> Vec<Vec<u8>> {
    fn walk<'n>(
        node: &'n Node,
        path: &mut Vec<Seg<'n>>,
        covered: bool,
        pattern: &[Pat],
        values: &mut Vec<Vec<u8>>,
    ) {
        let covered = covered || pattern_matches(pattern, path);
        match node {
            Node::Scalar(kind, text) => {
                if covered && *kind != ScalarKind::Null && !text.is_empty() {
                    values.push(text.clone());
                }
            }
            Node::Seq(items) => {
                for item in items {
                    path.push(Seg::Index);
                    walk(item, path, covered, pattern, values);
                    path.pop();
                }
            }
            Node::Map(entries) => {
                for (key, value) in entries {
                    path.push(Seg::Key(key));
                    walk(value, path, covered, pattern, values);
                    path.pop();
                }
            }
        }
    }
    let mut values = Vec::new();
    walk(node, &mut Vec::new(), false, pattern, &mut values);
    values
}

/// Everything read in the first phase of a run.
struct Prepared {
    tokenizer: MacTokenizer,
    matcher: Matcher,
    parsed: Vec<Result<Node, String>>,
    secret_counts: Vec<Vec<usize>>,
}

/// Reads the key, the secret list and every source, and builds the
/// dictionary. Any problem with a value that feeds the dictionary is fatal.
fn prepare(config: &Config, options: RunOptions) -> Result<Prepared, Fatal> {
    let tokenizer = load_tokenizer(config, options)?;
    let mut entries = load_secret_values(config, options)?;
    self_check(config, options)?;
    let parsed: Vec<Result<Node, String>> = config
        .sources
        .iter()
        .map(|source| read_source(source, config))
        .collect();
    let mut secret_counts = Vec::new();
    for (index, (source, result)) in config.sources.iter().zip(&parsed).enumerate() {
        if source.secrets.is_empty() {
            secret_counts.push(Vec::new());
            continue;
        }
        let node = match result {
            Ok(node) => node,
            Err(error) => {
                return fatal(format!(
                    "source[{index}] ({}) holds secrets but could not be read: {error}",
                    source.name
                ));
            }
        };
        let mut counts = Vec::with_capacity(source.secrets.len());
        for (rule, pattern) in source.secrets.iter().enumerate() {
            let values = collect_secrets(node, pattern);
            if values.is_empty() {
                return fatal(format!(
                    "source[{index}] ({}).secret[{rule}] matched no value; refusing to run with an incomplete dictionary",
                    source.name
                ));
            }
            if values.iter().any(|value| fold(value).len() < MIN_ENTRY_LEN) {
                return fatal(format!(
                    "source[{index}] ({}).secret[{rule}] found a value shorter than {MIN_ENTRY_LEN} bytes after folding; it cannot be masked safely",
                    source.name
                ));
            }
            counts.push(values.len());
            entries.extend(values);
        }
        secret_counts.push(counts);
    }
    let matcher = Matcher::new(&entries, MIN_ENTRY_LEN)
        .or_else(|_| fatal("dictionary: an entry is too short"))?;
    Ok(Prepared {
        tokenizer,
        matcher,
        parsed,
        secret_counts,
    })
}

/// Renders one source: redact, order, serialise and check the size.
fn render(
    source: &Source,
    node: &Node,
    prepared: &Prepared,
    config: &Config,
) -> Result<Vec<u8>, String> {
    let redactor = Redactor {
        rules: &source.allow,
        matcher: &prepared.matcher,
        tokenizer: &prepared.tokenizer,
    };
    let mut out = redactor.redact(node, &mut crate::core::tree::NoObserver);
    canonical_order(&mut out)
        .map_err(|_| "two keys of one mapping would be published identically".to_owned())?;
    let bytes = emit(source.output_format(), &out).map_err(|error| format!("emit: {error}"))?;
    if bytes.len() > config.limits.max_output_bytes {
        return Err("output larger than the configured limit".to_owned());
    }
    Ok(bytes)
}

/// Removes every published file and leaves markers where possible.
fn withdraw_everything(config: &Config, output: &OutputDir, matcher: Option<&Matcher>) {
    let mut keep = BTreeSet::new();
    for source in config.sources.iter().filter(|source| source.publish) {
        let marker = marker_name(&source.name);
        let safe_name = matcher.is_none_or(|matcher| !matcher.found_anywhere(marker.as_bytes()));
        if output.withdraw(&source.name, safe_name).is_ok() && safe_name {
            keep.insert(marker);
        }
    }
    let _ = output.reconcile(&keep);
}

/// Runs `generate`: publishes every source that can be published safely.
pub fn generate(config: &Config, options: RunOptions) -> Report {
    let mut report = Report::default();
    let output = match OutputDir::open(&config.output_dir, options.trust, config.output_group) {
        Ok(output) => output,
        Err(error) => {
            report.fatal = Some(format!("output directory: {error}"));
            return report;
        }
    };
    let prepared = match prepare(config, options) {
        Ok(prepared) => prepared,
        Err(Fatal(message)) => {
            withdraw_everything(config, &output, None);
            report.fatal = Some(message);
            return report;
        }
    };
    let mut keep = BTreeSet::new();
    for (source, parsed) in config.sources.iter().zip(&prepared.parsed) {
        if !source.publish {
            continue;
        }
        let rendered = parsed
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|node| render(source, node, &prepared, config));
        let outcome = match decide(&prepared.matcher, source.name.as_bytes(), &rendered) {
            Decision::Publish(approved) => output
                .publish(&source.name, &approved)
                .map(|()| true)
                .map_err(|error| format!("publish: {error}")),
            Decision::Withdraw => Err(match &rendered {
                Err(error) => error.clone(),
                Ok(_) => "final check found a dictionary entry or a forbidden byte".to_owned(),
            }),
        };
        match outcome {
            Ok(_) => {
                keep.insert(source.name.clone());
                report.published.push(source.name.clone());
            }
            Err(reason) => {
                let marker = marker_name(&source.name);
                let safe_name = !prepared.matcher.found_anywhere(marker.as_bytes());
                if output.withdraw(&source.name, safe_name).is_ok() && safe_name {
                    keep.insert(marker);
                }
                report.withdrawn.push((source.name.clone(), reason));
            }
        }
    }
    if let Err(error) = output.reconcile(&keep) {
        withdraw_everything(config, &output, Some(&prepared.matcher));
        report.fatal = Some(format!("output directory: {error}"));
    }
    report
}

/// Runs `check`: rules, ownership and permissions, key, secret list,
/// that each file source is a regular file, and the self-check. Sources are
/// not read.
pub fn check(config: &Config, options: RunOptions) -> Result<Vec<String>, Fatal> {
    let mut notes = Vec::new();
    OutputDir::open(&config.output_dir, options.trust, config.output_group)
        .or_else(|error| fatal(format!("output directory: {error}")))?;
    load_tokenizer(config, options)?;
    let values = load_secret_values(config, options)?;
    notes.push(format!("secret list: {} value(s)", values.len()));
    for (index, source) in config.sources.iter().enumerate() {
        if let Input::File(path) = &source.input {
            check_file(path, None)
                .or_else(|error| fatal(format!("source[{index}] ({}): {error}", source.name)))?;
        }
    }
    self_check(config, options)?;
    notes.push(format!("{} source(s) configured", config.sources.len()));
    Ok(notes)
}

struct Explainer<'a> {
    out: &'a mut String,
}

impl Observer for Explainer<'_> {
    fn observe(&mut self, path: &[Vec<u8>], item: Item, reason: Reason) {
        let shown: Vec<String> = path
            .iter()
            .map(|step| String::from_utf8_lossy(step).into_owned())
            .collect();
        let what = match item {
            Item::Key => "key  ",
            Item::Value => "value",
        };
        let why = match reason {
            Reason::Allowed { rule } => format!("clear     allow[{rule}]"),
            Reason::Secret => "secret    exactly a dictionary entry".to_owned(),
            Reason::ContainsSecret => "secret    contains a dictionary entry".to_owned(),
            Reason::TypeRejected { rule } => {
                format!("redacted  allow[{rule}] matched the path but its type refused the value")
            }
            Reason::NoRule => "redacted  no rule".to_owned(),
        };
        let _ = writeln!(self.out, "  {what} /{}  {why}", shown.join("/"));
    }
}

/// Runs `explain`: for every source, every key and value path (as it would
/// be published) and why it is shown or hidden. Values are never printed.
pub fn explain(config: &Config, options: RunOptions, only: Option<&str>) -> Result<String, Fatal> {
    let prepared = prepare(config, options)?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "dictionary: {} distinct entr(y/ies)",
        prepared.matcher.len()
    );
    for ((source, parsed), counts) in config
        .sources
        .iter()
        .zip(&prepared.parsed)
        .zip(&prepared.secret_counts)
    {
        if only.is_some_and(|only| only != source.name) {
            continue;
        }
        let _ = writeln!(
            out,
            "\nsource {}{}",
            source.name,
            if source.publish {
                ""
            } else {
                " (not published)"
            }
        );
        for (index, count) in counts.iter().enumerate() {
            let _ = writeln!(out, "  secret[{index}] matched {count} value(s)");
        }
        let node = match parsed {
            Ok(node) => node,
            Err(error) => {
                let _ = writeln!(out, "  unavailable: {error}");
                continue;
            }
        };
        let redactor = Redactor {
            rules: &source.allow,
            matcher: &prepared.matcher,
            tokenizer: &prepared.tokenizer,
        };
        redactor.redact(node, &mut Explainer { out: &mut out });
        match render(source, node, &prepared, config) {
            Err(error) => {
                let _ = writeln!(out, "  would be withdrawn: {error}");
            }
            Ok(bytes) if crate::core::matcher::gate(&prepared.matcher, &bytes).is_err() => {
                let _ = writeln!(out, "  would be withdrawn: the final check failed");
            }
            Ok(_) => {}
        }
    }
    Ok(out)
}
