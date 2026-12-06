//! `warpgate-recording`: reads decrypted Warpgate terminal recordings on the
//! reader's own machine.
//!
//! The gateway stores an encrypted recording file as a tar archive of `age`
//! segments. Unpack it, decrypt the segments in order with your own tool and
//! join them into one file first (the in-app documentation shows how), then:
//!
//! ```text
//! warpgate-recording text [--input] FILE...
//! warpgate-recording replay [--speed X] [--max-wait SECONDS] FILE...
//! ```
//!
//! Several files are read in the order given, as one recording; `-` is the
//! standard input. The tool has no encryption code, handles no key and makes
//! no network connection.

mod items;
mod replay;
mod sanitize;
mod text;

use std::io::{self, Write};
use std::process::ExitCode;

use items::{Item, Items, ReadError};

const USAGE: &str = "\
usage:
  warpgate-recording text [--input] FILE...
      Prints the session's output as plain text. Escape sequences are
      dropped; other control and invisible characters are shown as \\u{..}.
      --input   also prints what was typed, on lines marked [input]
  warpgate-recording replay [--speed X] [--max-wait SECONDS] FILE...
      Redraws the session's screen (text only) at the recorded pace.
      --speed X           plays X times faster (default 1)
      --max-wait SECONDS  shortens longer pauses to this (default 2)

FILE is a decrypted data.ndjson of a terminal recording. Several files are
read in the order given, as one recording; - reads the standard input.";

enum Command {
    Text { input: bool },
    Replay { speed: f64, max_wait: f64 },
}

fn parse_args(args: &[String]) -> Result<(Command, Vec<String>), String> {
    let (command, rest) = args.split_first().ok_or("no command given")?;
    let mut files = Vec::new();
    let mut input = false;
    let mut speed = 1.0_f64;
    let mut max_wait = 2.0_f64;
    let mut rest = rest.iter();
    let number = |value: Option<&String>, name: &str| -> Result<f64, String> {
        value
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .ok_or_else(|| format!("{name} needs a positive number"))
    };
    let mut only_files = false;
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            _ if only_files => files.push(arg.clone()),
            "--" => only_files = true,
            "--input" if command == "text" => input = true,
            "--speed" if command == "replay" => speed = number(rest.next(), "--speed")?,
            "--max-wait" if command == "replay" => {
                max_wait = number(rest.next(), "--max-wait")?;
            }
            option if option.starts_with("--") => return Err(format!("unknown option {option}")),
            _ => files.push(arg.clone()),
        }
    }
    if files.is_empty() {
        return Err("no file given".into());
    }
    let command = match command.as_str() {
        "text" => Command::Text { input },
        "replay" => Command::Replay { speed, max_wait },
        other => return Err(format!("unknown command {other}")),
    };
    Ok((command, files))
}

fn fail(message: &str) -> ExitCode {
    eprintln!("warpgate-recording: {message}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let (command, files) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => return fail(&format!("{message}\n\n{USAGE}")),
    };
    let reader = match items::open(&files) {
        Ok(reader) => reader,
        Err(e) => return fail(&e.to_string()),
    };
    let mut items = Items::new(reader);
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let result = match command {
        Command::Text { input } => run_text(&mut items, input, &mut out),
        Command::Replay { speed, max_wait } => run_replay(&mut items, speed, max_wait, &mut out),
    };
    if items.truncated {
        eprintln!(
            "warpgate-recording: the last line was cut off (the gateway stopped abruptly) and was skipped"
        );
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Read(e)) => fail(&e.to_string()),
        Err(Failure::Write(e)) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(Failure::Write(e)) => fail(&e.to_string()),
        Err(Failure::Emulator) => fail("the terminal emulator failed on this recording; try text"),
    }
}

enum Failure {
    Read(ReadError),
    Write(io::Error),
    Emulator,
}

fn run_text<R: io::Read>(
    items: &mut Items<R>,
    include_input: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let mut writer = text::TextWriter::new(include_input);
    while let Some(item) = items.next_item().map_err(Failure::Read)? {
        if let Item::Data { stream, data, .. } = item {
            writer.push(stream, &data, out).map_err(Failure::Write)?;
        }
    }
    writer.finish(out).map_err(Failure::Write)
}

fn run_replay<R: io::Read>(
    items: &mut Items<R>,
    speed: f64,
    max_wait: f64,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let mut screen = replay::Screen::new();
    let mut previous: Option<f32> = None;
    out.write_all(b"\x1b[H\x1b[2J").map_err(Failure::Write)?;
    while let Some(item) = items.next_item().map_err(Failure::Read)? {
        let time = match &item {
            Item::Data { time, .. } | Item::Resize { time, .. } => *time,
        };
        if let Some(previous) = previous {
            std::thread::sleep(replay::delay(previous, time, speed, max_wait));
        }
        previous = Some(time);
        match item {
            Item::Data { stream, data, .. } => screen.feed(stream, &data),
            Item::Resize { cols, rows, .. } => screen.resize(cols, rows),
        }
        .map_err(|_| Failure::Emulator)?;
        screen.draw(out).map_err(Failure::Write)?;
    }
    out.write_all(b"\r\n").map_err(Failure::Write)?;
    out.flush().map_err(Failure::Write)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::float_cmp)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn arguments() {
        let (command, files) = parse_args(&args(&["text", "--input", "a", "b"])).unwrap();
        assert!(matches!(command, Command::Text { input: true }));
        assert_eq!(files, ["a", "b"]);
        let (command, files) =
            parse_args(&args(&["replay", "--speed", "4", "-", "--max-wait", "0.5"])).unwrap();
        assert!(
            matches!(command, Command::Replay { speed, max_wait } if speed == 4.0 && max_wait == 0.5)
        );
        assert_eq!(files, ["-"]);
        let (_, files) = parse_args(&args(&["text", "--", "--input"])).unwrap();
        assert_eq!(files, ["--input"]);

        assert!(parse_args(&args(&[])).is_err());
        assert!(parse_args(&args(&["text"])).is_err());
        assert!(parse_args(&args(&["text", "--speed", "2", "a"])).is_err());
        assert!(parse_args(&args(&["replay", "--speed", "-1", "a"])).is_err());
        assert!(parse_args(&args(&["replay", "--speed", "NaN", "a"])).is_err());
        assert!(parse_args(&args(&["decrypt", "a"])).is_err());
    }

    #[test]
    fn text_of_a_recording() {
        let input = b"{\"time\":0.0,\"cols\":80,\"rows\":24}\n\
            {\"time\":0.0,\"snapshot\":\"AA==\"}\n\
            {\"time\":0.5,\"stream\":\"Output\",\"data\":\"G1szMW1oaRtbMG0NCg==\"}\n";
        let mut items = Items::new(&input[..]);
        let mut out = Vec::new();
        assert!(run_text(&mut items, false, &mut out).is_ok());
        assert_eq!(out, b"hi\n");
    }

    /// The published sample, decrypted, and as a decrypted abrupt stop
    /// leaves it (cut inside a line)
    #[test]
    fn text_of_the_published_sample() {
        let plain = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/recording-encryption-sample/data.ndjson"
        ))
        .unwrap();

        let mut items = Items::new(&plain[..]);
        let mut out = Vec::new();
        assert!(run_text(&mut items, false, &mut out).is_ok());
        assert!(!items.truncated);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2000);
        assert!(text.starts_with("line 1 of the sample recording\nline 2 "));
        assert!(text.ends_with("line 2000 of the sample recording\n"));

        let cut = &plain[..2 * 64 * 1024];
        let mut items = Items::new(cut);
        let mut out = Vec::new();
        assert!(run_text(&mut items, false, &mut out).is_ok());
        assert!(items.truncated);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() > 1000 && lines.len() < 2000);
        assert_eq!(
            lines.last().copied(),
            Some(format!("line {} of the sample recording", lines.len()).as_str())
        );
    }

    #[test]
    fn replay_of_a_recording() {
        let input = b"{\"time\":0.0,\"cols\":10,\"rows\":2}\n\
            {\"time\":0.0,\"stream\":\"Output\",\"data\":\"G1szMW1oaRtbMG0NCg==\"}\n";
        let mut items = Items::new(&input[..]);
        let mut out = Vec::new();
        assert!(run_replay(&mut items, 1.0, 0.0, &mut out).is_ok());
        let drawn = String::from_utf8(out).unwrap();
        assert!(
            drawn.ends_with("\x1b[Hhi\x1b[K\r\n\x1b[K\x1b[J\r\n"),
            "{drawn:?}"
        );
    }
}
