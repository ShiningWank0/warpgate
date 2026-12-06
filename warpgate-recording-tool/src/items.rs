//! Reads the items of decrypted terminal recordings (`data.ndjson`).
//!
//! Several inputs are read as one stream, in the order given: a recording
//! split into several files is read by naming them in order. Each line is
//! one item. Only the three terminal item shapes are accepted, with no other
//! field; anything else stops the tool with the line number. A last line
//! without its newline is what an abrupt stop of the gateway leaves behind,
//! so it is skipped with a warning.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};

use data_encoding::BASE64;
use serde::Deserialize;

#[derive(Deserialize, Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum Stream {
    Input,
    #[default]
    Output,
    Error,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotLine {
    #[allow(dead_code)]
    time: f32,
    #[allow(dead_code)]
    snapshot: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DataLine {
    time: f32,
    #[serde(default)]
    stream: Stream,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResizeLine {
    time: f32,
    cols: u32,
    rows: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Line {
    Snapshot(#[allow(dead_code)] SnapshotLine),
    Data(DataLine),
    Resize(ResizeLine),
}

/// One item. Keyframe snapshots are not returned: reading from the start,
/// the data items already hold everything they show.
#[derive(Debug, PartialEq)]
pub enum Item {
    Data {
        time: f32,
        stream: Stream,
        data: Vec<u8>,
    },
    Resize {
        time: f32,
        cols: u32,
        rows: u32,
    },
}

#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    /// Line `n` (counted from 1 over all inputs) is not a terminal item
    NotAnItem(u64),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::NotAnItem(n) => write!(
                f,
                "line {n} is not a terminal recording item (only decrypted data.ndjson files of terminal recordings are read)"
            ),
        }
    }
}

/// Opens the inputs in order as one stream; `-` is the standard input
pub fn open(paths: &[String]) -> io::Result<Box<dyn Read>> {
    let mut stream: Box<dyn Read> = Box::new(io::empty());
    for path in paths {
        let next: Box<dyn Read> = if path == "-" {
            Box::new(io::stdin())
        } else {
            Box::new(
                File::open(path).map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?,
            )
        };
        stream = Box::new(stream.chain(next));
    }
    Ok(stream)
}

pub struct Items<R> {
    reader: BufReader<R>,
    line: Vec<u8>,
    number: u64,
    /// Set when the last line had no newline and was skipped
    pub truncated: bool,
}

impl<R: Read> Items<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            line: Vec::new(),
            number: 0,
            truncated: false,
        }
    }

    pub fn next_item(&mut self) -> Result<Option<Item>, ReadError> {
        loop {
            self.line.clear();
            let read = self
                .reader
                .read_until(b'\n', &mut self.line)
                .map_err(ReadError::Io)?;
            if read == 0 {
                return Ok(None);
            }
            self.number += 1;
            let complete = self.line.last() == Some(&b'\n');
            let text = self.line.strip_suffix(b"\n").unwrap_or(&self.line);
            if text.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match parse(text) {
                Some(Line::Snapshot(_)) => {}
                Some(Line::Data(line)) => {
                    let Ok(data) = BASE64.decode(line.data.as_bytes()) else {
                        return Err(ReadError::NotAnItem(self.number));
                    };
                    return Ok(Some(Item::Data {
                        time: line.time,
                        stream: line.stream,
                        data,
                    }));
                }
                Some(Line::Resize(line)) => {
                    return Ok(Some(Item::Resize {
                        time: line.time,
                        cols: line.cols,
                        rows: line.rows,
                    }));
                }
                None if !complete => {
                    self.truncated = true;
                    return Ok(None);
                }
                None => return Err(ReadError::NotAnItem(self.number)),
            }
        }
    }
}

fn parse(text: &[u8]) -> Option<Line> {
    serde_json::from_slice(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(input: &[u8]) -> (Result<Vec<Item>, String>, bool) {
        let mut items = Items::new(input);
        let mut out = Vec::new();
        loop {
            match items.next_item() {
                Ok(Some(item)) => out.push(item),
                Ok(None) => return (Ok(out), items.truncated),
                Err(e) => return (Err(e.to_string()), items.truncated),
            }
        }
    }

    #[test]
    fn reads_the_three_shapes() {
        let input = b"{\"time\":0.0,\"cols\":80,\"rows\":24}\n\
            {\"time\":0.0,\"snapshot\":\"AA==\"}\n\
            {\"time\":0.5,\"stream\":\"Output\",\"data\":\"aGk=\"}\n\
            {\"time\":0.7,\"stream\":\"Input\",\"data\":\"bHM=\"}\n\
            {\"time\":0.9,\"data\":\"IQ==\"}\n";
        let (items, truncated) = read_all(input);
        assert!(!truncated);
        assert_eq!(
            items.unwrap(),
            vec![
                Item::Resize {
                    time: 0.0,
                    cols: 80,
                    rows: 24
                },
                Item::Data {
                    time: 0.5,
                    stream: Stream::Output,
                    data: b"hi".to_vec()
                },
                Item::Data {
                    time: 0.7,
                    stream: Stream::Input,
                    data: b"ls".to_vec()
                },
                Item::Data {
                    time: 0.9,
                    stream: Stream::Output,
                    data: b"!".to_vec()
                },
            ]
        );
    }

    #[test]
    fn other_lines_are_refused() {
        for bad in [
            &b"{\"time\":0.5,\"data\":\"aGk=\",\"extra\":1}\n"[..],
            b"{\"time\":0.5,\"data\":\"not base64\"}\n",
            b"{\"request\":{}}\n",
            b"not json\n",
        ] {
            let (items, _) = read_all(bad);
            assert_eq!(
                items.unwrap_err(),
                ReadError::NotAnItem(1).to_string(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn a_cut_last_line_is_skipped() {
        let (items, truncated) = read_all(b"{\"time\":0.5,\"data\":\"aGk=\"}\n{\"time\":0.6,\"da");
        assert_eq!(items.unwrap().len(), 1);
        assert!(truncated);
    }

    #[test]
    fn inputs_are_read_in_order() {
        let dir = std::env::temp_dir().join(format!("wg-recording-tool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("1");
        let second = dir.join("2");
        std::fs::write(&first, b"{\"time\":0.1,\"data\":\"YQ==\"}\n").unwrap();
        std::fs::write(&second, b"{\"time\":0.2,\"data\":\"Yg==\"}\n").unwrap();
        let paths = [first.display().to_string(), second.display().to_string()];
        let mut items = Items::new(open(&paths).unwrap());
        let mut data = Vec::new();
        while let Some(Item::Data { data: chunk, .. }) = items.next_item().unwrap() {
            data.extend(chunk);
        }
        assert_eq!(data, b"ab");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
