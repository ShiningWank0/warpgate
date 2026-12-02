//! The `warpgate-redact` command.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use warpgate_redact::fsx::Trust;
use warpgate_redact::pipeline::{self, RunOptions};
use warpgate_redact::probe;

const DEFAULT_RULES: &str = "/etc/warpgate-redact/rules.toml";

const USAGE: &str = "\
usage: warpgate-redact <command> [--rules PATH]

commands:
  generate             publish redacted copies of every source (exit 0: all
                       published, 1: some withdrawn, 2: nothing could be done)
  check                check the rules, ownership, permissions, key, secret
                       list and the reader self-check without reading sources
  explain [--source N] show every key and value path and why it is shown or
                       hidden; never prints values (administrators only)

The rules file defaults to /etc/warpgate-redact/rules.toml. Must run as root.";

fn log(message: &str) {
    eprintln!("warpgate-redact: {message}");
}

fn usage_error(message: &str) -> ExitCode {
    log(message);
    eprintln!("{USAGE}");
    ExitCode::from(64)
}

fn status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(2))
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some(command) = args.first().and_then(|arg| arg.to_str()) else {
        return usage_error("missing command");
    };
    if command == probe::PROBE_COMMAND {
        return status(probe::child_main(args.get(1..).unwrap_or(&[])));
    }
    if matches!(command, "-h" | "--help" | "help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let mut rules = PathBuf::from(DEFAULT_RULES);
    let mut only = None;
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        match arg.to_str() {
            Some("--rules") => match rest.next() {
                Some(path) => rules = PathBuf::from(path),
                None => return usage_error("--rules needs a path"),
            },
            Some("--source") if command == "explain" => {
                match rest.next().and_then(|name| name.to_str()) {
                    Some(name) => only = Some(name.to_owned()),
                    None => return usage_error("--source needs a name"),
                }
            }
            _ => return usage_error("unknown argument"),
        }
    }
    if !matches!(command, "generate" | "check" | "explain") {
        return usage_error("unknown command");
    }
    if !cfg!(target_os = "linux") {
        log("only Linux is supported");
        return ExitCode::from(2);
    }
    if !rustix::process::geteuid().is_root() {
        log("must run as root");
        return ExitCode::from(2);
    }
    let options = RunOptions {
        trust: Trust { owner: 0 },
        self_check: true,
        probe_program: None,
    };
    let config = match pipeline::load_rules(&rules, options) {
        Ok(config) => config,
        Err(error) => {
            log(&error.0);
            return ExitCode::from(2);
        }
    };
    match command {
        "generate" => {
            let report = pipeline::generate(&config, options);
            for (name, reason) in &report.withdrawn {
                log(&format!("source {name}: unavailable: {reason}"));
            }
            if let Some(reason) = &report.fatal {
                log(&format!("nothing published: {reason}"));
            }
            log(&format!(
                "{} published, {} unavailable",
                report.published.len(),
                report.withdrawn.len()
            ));
            status(report.exit_code())
        }
        "check" => match pipeline::check(&config, options) {
            Ok(notes) => {
                for note in notes {
                    println!("{note}");
                }
                println!("ok");
                ExitCode::SUCCESS
            }
            Err(error) => {
                log(&error.0);
                ExitCode::from(2)
            }
        },
        _ => match pipeline::explain(&config, options, only.as_deref()) {
            Ok(text) => {
                print!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                log(&error.0);
                ExitCode::from(2)
            }
        },
    }
}
