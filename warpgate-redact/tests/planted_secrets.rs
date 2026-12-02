//! Property test for the real guarantee, covering the parsers that are
//! outside the proofs: generate documents in every format with secrets
//! planted in values, keys, comments, anchors, nested and escaped positions
//! and in the allow-list itself, run the whole pipeline, and check that no
//! published byte sequence contains a secret under the documented
//! transformations.
//!
//! `REDACT_FUZZ_SEED` and `REDACT_FUZZ_CASES` change the seed and the number
//! of documents per format.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::pedantic,
    clippy::nursery
)]

mod common;

use std::fmt::Write as _;

use common::{Site, leaks, write};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
    fn word(&mut self, alphabet: &[u8], min: usize, max: usize) -> String {
        let len = min + self.below(max - min + 1);
        (0..len).map(|_| char::from(*self.pick(alphabet))).collect()
    }
}

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const PASSWORD: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!%&*+,;<=>?@^~-_.";

#[derive(Clone, Debug)]
enum T {
    Str(String),
    Int(i64),
    Bool(bool),
    Null,
    Seq(Vec<T>),
    Map(Vec<(String, T)>),
}

struct Case {
    secrets: Vec<String>,
    /// Transformed spellings of the secrets, to plant.
    spellings: Vec<String>,
    rng: Rng,
}

fn reversed(secret: &str) -> String {
    let mut labels: Vec<&str> = secret.split('.').collect();
    labels.reverse();
    labels.join(".")
}

fn spellings(secret: &str, rng: &mut Rng) -> Vec<String> {
    let mut out = vec![
        secret.to_owned(),
        secret.to_ascii_uppercase(),
        secret.replace('.', "-"),
        secret.replace('.', "_"),
        secret.replace('.', ""),
        reversed(secret),
        secret.replace('.', "-").to_ascii_lowercase(),
    ];
    // Mixed case and an inserted separator.
    let mixed: String = secret
        .chars()
        .map(|c| {
            if rng.chance(50) {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    out.push(mixed);
    if secret.len() > 2 {
        let (a, b) = secret.split_at(secret.len() / 2);
        if a.is_char_boundary(a.len()) {
            out.push(format!("{a}_{b}"));
        }
    }
    out
}

impl Case {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed | 1);
        let mut secrets = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let secret = match rng.below(4) {
                0 => "example.invalid".to_owned(),
                1 => format!("{}.example.invalid", rng.word(LOWER, 3, 8)),
                2 => format!("{}@example.invalid", rng.word(LOWER, 3, 8)),
                _ => rng.word(PASSWORD, 10, 20),
            };
            secrets.push(secret);
        }
        let mut spellings_all = Vec::new();
        for secret in &secrets {
            spellings_all.extend(spellings(secret, &mut rng));
        }
        Self {
            secrets,
            spellings: spellings_all,
            rng,
        }
    }

    fn spelling(&mut self) -> String {
        let spelling = self.rng.pick(&self.spellings).clone();
        match self.rng.below(6) {
            0 => format!("https://{spelling}/path"),
            1 => format!("{spelling}-backup"),
            2 => format!("docker.io/{}/app:1", spelling.to_ascii_lowercase()),
            3 => spelling.replace(['.', '@'], ""),
            _ => spelling,
        }
    }

    fn key(&mut self, depth: usize) -> String {
        const KEYS: &[&str] = &[
            "services", "image", "name", "ports", "labels", "env", "items", "enabled", "port",
            "mode", "tags", "x", "web", "db", "proxy",
        ];
        if self.rng.chance(12) {
            return self.spelling();
        }
        if self.rng.chance(8) {
            return self.rng.word(PASSWORD, 1, 6);
        }
        if depth == 0 && self.rng.chance(50) {
            return (*self.rng.pick(&[
                "services", "items", "env", "x", "port", "image", "tags", "labels", "mode",
            ]))
            .to_owned();
        }
        (*self.rng.pick(KEYS)).to_owned()
    }

    fn scalar(&mut self, nulls: bool) -> T {
        const VALUES: &[&str] = &[
            "docker.io/library/nginx:1.25",
            "ghcr.io/acme/app:v2",
            "8080:80",
            "51820:51820/udp",
            "unless-stopped",
            "true",
            "1h30m",
            "web_1",
            "v1.2.3",
            "fast",
            "a1",
            "8443",
            "x y",
            "tab\there",
            "ünïcödé",
            "日本",
            "",
        ];
        match self.rng.below(10) {
            0..=2 => T::Str(self.spelling()),
            3 => T::Int(self.rng.below(70000) as i64 - 10),
            4 => T::Bool(self.rng.chance(50)),
            5 if nulls => T::Null,
            6 => T::Str(self.rng.word(PASSWORD, 0, 12)),
            _ => T::Str((*self.rng.pick(VALUES)).to_owned()),
        }
    }

    fn tree(&mut self, depth: usize, nulls: bool) -> T {
        if depth >= 4 || (depth > 0 && self.rng.chance(35)) {
            return self.scalar(nulls);
        }
        if self.rng.chance(30) {
            let len = self.rng.below(4);
            T::Seq((0..len).map(|_| self.tree(depth + 1, nulls)).collect())
        } else {
            let len = 1 + self.rng.below(4);
            let mut entries: Vec<(String, T)> = Vec::new();
            for _ in 0..len {
                let key = self.key(depth);
                if key == "<<" || entries.iter().any(|(existing, _)| *existing == key) {
                    continue;
                }
                let value = self.tree(depth + 1, nulls);
                entries.push((key, value));
            }
            T::Map(entries)
        }
    }

    /// A value that an allow rule's type would accept, sometimes built from
    /// a secret spelling (so only the dictionary stands between it and the
    /// output).
    fn allowed_looking(&mut self, kind: usize) -> T {
        let secret: String = self
            .rng
            .pick(&self.spellings)
            .to_ascii_lowercase()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "");
        let planted = self.rng.chance(40) && !secret.is_empty();
        let text = match kind {
            0 if planted => format!("docker.io/{secret}/app:1"),
            0 => (*self
                .rng
                .pick(&["docker.io/library/nginx:1.25", "ghcr.io/acme/app:v2"]))
            .to_owned(),
            1 if planted => secret,
            1 => (*self.rng.pick(&["web_1", "db", "proxy-2"])).to_owned(),
            2 => (*self.rng.pick(&["8080:80", "51820:51820/udp", "443"])).to_owned(),
            _ => return T::Bool(self.rng.chance(50)),
        };
        T::Str(text)
    }

    /// A Compose-like tree that mostly follows the allow rules.
    fn compose_tree(&mut self) -> T {
        let mut services = Vec::new();
        for index in 0..1 + self.rng.below(3) {
            let name = if self.rng.chance(20) {
                self.spelling()
            } else {
                format!("svc{index}")
            };
            let mut fields = vec![
                ("image".to_owned(), self.allowed_looking(0)),
                ("name".to_owned(), self.allowed_looking(1)),
                ("enabled".to_owned(), self.allowed_looking(3)),
                (
                    "ports".to_owned(),
                    T::Seq(vec![self.allowed_looking(2), self.scalar(false)]),
                ),
            ];
            let mut labels = Vec::new();
            for label in 0..self.rng.below(3) {
                let key = if self.rng.chance(30) {
                    self.allowed_looking(1)
                } else {
                    T::Str(format!("l{label}"))
                };
                if let T::Str(key) = key
                    && !labels.iter().any(|(existing, _)| *existing == key)
                {
                    labels.push((key, self.allowed_looking(1)));
                }
            }
            fields.push(("labels".to_owned(), T::Map(labels)));
            if !services.iter().any(|(existing, _)| *existing == name) {
                services.push((name, T::Map(fields)));
            }
        }
        let mut root = vec![("services".to_owned(), T::Map(services))];
        if self.rng.chance(50) {
            root.push(("x".to_owned(), T::Str("v1.2.3".to_owned())));
        }
        if self.rng.chance(50) {
            root.push((
                "tags".to_owned(),
                T::Seq(vec![T::Str("a1".to_owned()), T::Str(self.spelling())]),
            ));
        }
        T::Map(root)
    }

    fn comment(&mut self) -> String {
        format!(
            "# note {} {}",
            self.spelling(),
            self.rng.word(PASSWORD, 0, 5)
        )
    }

    fn rules(&mut self, format: &str, file: &str) -> String {
        let secret_enum = self.spelling().replace(
            |c: char| !c.is_ascii_alphanumeric() && !"._:/@+-".contains(c),
            "",
        );
        let secret_enum = if secret_enum.is_empty() {
            "zz".to_owned()
        } else {
            secret_enum
        };
        let registry = self.secrets[0].to_ascii_lowercase().replace(
            |c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-',
            "",
        );
        let registry = if registry.is_empty() {
            "ghcr.io".to_owned()
        } else {
            registry
        };
        format!(
            r#"version = 1
reader = "agent-view"
key_file = "@DIR@/etc/token.key"
secret_values_file = "@DIR@/etc/secrets.list"

[output]
dir = "@DIR@/view"

[[source]]
name = "doc"
file = "@DIR@/stack/{file}"
format = "{format}"
allow = [
  {{ path = ["services", {{ type = "identifier" }}, "image"], type = "image", registries = ["docker.io", "ghcr.io", "{registry}"] }},
  {{ path = ["image"], type = "image", registries = ["docker.io", "{registry}"] }},
  {{ path = ["services", {{ type = "identifier" }}, "ports", "[]"], type = "port_mapping" }},
  {{ path = ["services", {{ type = "identifier" }}, "enabled"], type = "bool" }},
  {{ path = ["services", {{ type = "identifier" }}, "name"], type = "identifier" }},
  {{ path = ["services", {{ type = "identifier" }}, "labels", {{ type = "identifier" }}], type = "identifier" }},
  {{ path = ["items", "[]", "mode"], type = "enum", values = ["fast", "slow", "{secret_enum}"] }},
  {{ path = ["items", "[]"], type = "identifier" }},
  {{ path = ["env", "*"], type = "identifier" }},
  {{ path = ["x"], type = "version" }},
  {{ path = ["port"], type = "port" }},
  {{ path = ["tags", "[]"], type = "enum", values = ["a1", "b2", "{secret_enum}"] }},
  {{ path = [{{ type = "identifier" }}, "name"], type = "identifier" }},
  {{ path = [{{ type = "identifier" }}, {{ type = "identifier" }}], type = "identifier" }},
  {{ path = ["mode"], type = "duration" }},
  {{ path = ["labels", "*"] }},
  {{ path = ["{secret_enum}"], type = "identifier" }},
]
"#
        )
    }
}

// ------------------------------------------------------------- YAML writer

fn yaml_escape_double(case: &mut Case, text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            c if (c.is_ascii_alphanumeric() || c == '.') && case.rng.chance(15) => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if !c.is_ascii() && case.rng.chance(50) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_scalar(case: &mut Case, text: &str) -> String {
    let plain_ok = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
        && text
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && !["true", "false", "null", "yes", "no", "on", "off", "y", "n"]
            .contains(&text.to_ascii_lowercase().as_str())
        && text.parse::<f64>().is_err();
    match case.rng.below(3) {
        0 if plain_ok => text.to_owned(),
        1 if !text.contains(['\t']) => format!("'{}'", text.replace('\'', "''")),
        _ => yaml_escape_double(case, text),
    }
}

struct YamlWriter {
    out: String,
    /// Finished anchors and whether they are mappings.
    anchors: Vec<(String, bool)>,
}

fn yaml_value_inline(case: &mut Case, value: &T) -> Option<String> {
    match value {
        T::Str(text) => Some(yaml_scalar(case, text)),
        T::Int(n) => Some(n.to_string()),
        T::Bool(b) => Some(if case.rng.chance(80) {
            b.to_string()
        } else {
            yaml_scalar(case, &b.to_string())
        }),
        T::Null => Some((*case.rng.pick(&["null", "~", ""])).to_owned()),
        T::Seq(items) if items.is_empty() => Some("[]".to_owned()),
        T::Map(entries) if entries.is_empty() => Some("{}".to_owned()),
        _ => None,
    }
}

impl YamlWriter {
    fn comment(&mut self, case: &mut Case) {
        if case.rng.chance(20) {
            let comment = case.comment();
            self.out.push(' ');
            self.out.push_str(&comment);
        }
        self.out.push('\n');
    }

    fn anchor_name(case: &mut Case) -> String {
        // Anchor names may carry secrets too; they must never be published.
        let base = case
            .spelling()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "");
        format!("{base}{}", case.rng.word(LOWER, 2, 4))
    }

    /// Writes `value` after `key:` or `-` at the given indentation.
    fn after(&mut self, case: &mut Case, value: &T, indent: usize) {
        if case.rng.chance(8) && !self.anchors.is_empty() {
            let (name, _) = case.rng.pick(&self.anchors).clone();
            self.out.push_str(&format!(" *{name}"));
            self.comment(case);
            return;
        }
        if let Some(inline) = yaml_value_inline(case, value) {
            if !inline.is_empty() {
                self.out.push(' ');
                self.out.push_str(&inline);
            }
            self.comment(case);
            return;
        }
        let anchor = case.rng.chance(20).then(|| Self::anchor_name(case));
        if let Some(name) = &anchor {
            self.out.push_str(&format!(" &{name}"));
        }
        self.comment(case);
        match value {
            T::Map(entries) => self.map(case, entries, indent + 2),
            T::Seq(items) => self.seq(case, items, indent + 2),
            _ => unreachable!(),
        }
        if let Some(name) = anchor {
            self.anchors.push((name, matches!(value, T::Map(_))));
        }
    }

    fn map(&mut self, case: &mut Case, entries: &[(String, T)], indent: usize) {
        if case.rng.chance(10) {
            let comment = case.comment();
            self.out
                .push_str(&format!("{}{comment}\n", " ".repeat(indent)));
        }
        // A merge key from a finished mapping anchor; merged keys never
        // override explicit ones.
        if case.rng.chance(15)
            && let Some((name, _)) = self.anchors.iter().find(|(_, is_map)| *is_map).cloned()
        {
            self.out
                .push_str(&format!("{}<<: *{name}\n", " ".repeat(indent)));
        }
        for (key, value) in entries {
            let key = yaml_scalar(case, key);
            self.out.push_str(&format!("{}{key}:", " ".repeat(indent)));
            self.after(case, value, indent);
        }
    }

    fn seq(&mut self, case: &mut Case, items: &[T], indent: usize) {
        for item in items {
            self.out.push_str(&format!("{}-", " ".repeat(indent)));
            self.after(case, item, indent);
        }
    }
}

fn yaml(case: &mut Case, tree: &T) -> String {
    let mut writer = YamlWriter {
        out: String::new(),
        anchors: Vec::new(),
    };
    writer.out.push_str(&case.comment());
    writer.out.push('\n');
    if case.rng.chance(30) {
        writer.out.push_str("---\n");
    }
    match tree {
        T::Map(entries) if !entries.is_empty() => writer.map(case, entries, 0),
        T::Seq(items) if !items.is_empty() => writer.seq(case, items, 0),
        other => {
            let inline = yaml_value_inline(case, other).unwrap_or_default();
            writer.out.push_str(&inline);
            writer.out.push('\n');
        }
    }
    writer.out
}

// ------------------------------------------------------------- JSON writer

fn json_string(case: &mut Case, text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            c if case.rng.chance(15) || (c as u32) < 0x20 => {
                let mut buffer = [0u16; 2];
                for unit in c.encode_utf16(&mut buffer) {
                    let _ = write!(out, "\\u{unit:04X}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json(case: &mut Case, value: &T) -> String {
    match value {
        T::Str(text) => json_string(case, text),
        T::Int(n) => n.to_string(),
        T::Bool(b) => b.to_string(),
        T::Null => "null".to_owned(),
        T::Seq(items) => {
            let parts: Vec<String> = items.iter().map(|item| json(case, item)).collect();
            format!("[{}]", parts.join(", "))
        }
        T::Map(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(key, value)| format!("{}: {}", json_string(case, key), json(case, value)))
                .collect();
            format!("{{\n{}\n}}", parts.join(",\n"))
        }
    }
}

// ------------------------------------------------------------- TOML writer

fn toml_string(case: &mut Case, text: &str) -> String {
    if !text.contains(['\'', '\t']) && case.rng.chance(30) {
        return format!("'{text}'");
    }
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            c if case.rng.chance(15) => {
                let _ = write!(out, "\\u{:04X}", c as u32 & 0xffff);
                if (c as u32) > 0xffff {
                    out.push('?');
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_key(case: &mut Case, key: &str) -> String {
    if !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && case.rng.chance(70)
    {
        key.to_owned()
    } else {
        toml_string(case, key)
    }
}

fn toml_inline(case: &mut Case, value: &T) -> String {
    match value {
        T::Str(text) => toml_string(case, text),
        T::Int(n) => n.to_string(),
        T::Bool(b) => b.to_string(),
        T::Null => "\"null\"".to_owned(),
        T::Seq(items) => {
            let parts: Vec<String> = items.iter().map(|item| toml_inline(case, item)).collect();
            format!("[{}]", parts.join(", "))
        }
        T::Map(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(key, value)| {
                    format!("{} = {}", toml_key(case, key), toml_inline(case, value))
                })
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
    }
}

fn toml(case: &mut Case, tree: &T) -> String {
    let entries = match tree {
        T::Map(entries) => entries.clone(),
        other => vec![("root".to_owned(), other.clone())],
    };
    let mut out = format!("{}\n", case.comment());
    let mut tables = Vec::new();
    for (key, value) in &entries {
        match value {
            T::Map(children) if case.rng.chance(50) => tables.push((key.clone(), children.clone())),
            _ => {
                let line = format!("{} = {}", toml_key(case, key), toml_inline(case, value));
                out.push_str(&line);
                if case.rng.chance(20) {
                    out.push_str(&format!(" {}", case.comment()));
                }
                out.push('\n');
            }
        }
    }
    for (key, children) in tables {
        out.push_str(&format!("\n[{}]\n", toml_key(case, &key)));
        for (child, value) in children {
            out.push_str(&format!(
                "{} = {}\n",
                toml_key(case, &child),
                toml_inline(case, &value)
            ));
        }
    }
    out
}

// -------------------------------------------------------------- env writer

fn env(case: &mut Case, tree: &T) -> String {
    let mut out = format!("{}\n", case.comment());
    let T::Map(entries) = tree else {
        return out;
    };
    let mut names = Vec::new();
    for (key, value) in entries {
        let name: String = key
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let name = if name.starts_with(|c: char| c.is_ascii_digit()) || name.is_empty() {
            format!("_{name}")
        } else {
            name
        };
        if names.contains(&name) {
            continue;
        }
        names.push(name.clone());
        let text = match value {
            T::Str(text) => text.clone(),
            T::Int(n) => n.to_string(),
            T::Bool(b) => b.to_string(),
            _ => case.spelling(),
        };
        let text: String = text
            .chars()
            .filter(|c| !"\"'#$\\`\n\r".contains(*c))
            .collect();
        let quoted = match case.rng.below(3) {
            0 => format!("'{text}'"),
            1 => format!("\"{text}\""),
            _ if text.trim() == text => text,
            _ => format!("'{text}'"),
        };
        out.push_str(&format!("{name}={quoted}\n"));
        if case.rng.chance(15) {
            out.push_str(&format!("{}\n", case.comment()));
        }
    }
    out
}

// -------------------------------------------------------------------- run

#[derive(Default, Debug)]
struct Stats {
    published: usize,
    withdrawn: usize,
    clear_values: usize,
}

fn run_format(format: &str, file: &str, writer: fn(&mut Case, &T) -> String, nulls: bool) -> Stats {
    let seed: u64 = std::env::var("REDACT_FUZZ_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(0x5eed_1234_abcd_0001);
    let cases: u64 = std::env::var("REDACT_FUZZ_CASES")
        .ok()
        .and_then(|cases| cases.parse().ok())
        .unwrap_or(250);
    let mut stats = Stats::default();
    let site = Site::new(format);
    for index in 0..cases {
        let mut case = Case::new(
            seed.wrapping_mul(31)
                .wrapping_add(index)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15),
        );
        let tree = if index % 2 == 0 {
            case.compose_tree()
        } else {
            case.tree(0, nulls)
        };
        let document = writer(&mut case, &tree);
        let rules = case.rules(format, file);
        write(
            &site.path(&format!("stack/{file}")),
            document.as_bytes(),
            0o644,
        );
        write(
            &site.path("etc/secrets.list"),
            format!("{}\n", case.secrets.join("\n")).as_bytes(),
            0o600,
        );
        let report = site.generate(&rules);
        assert_eq!(report.fatal, None, "case {index}");
        if std::env::var_os("REDACT_FUZZ_VERBOSE").is_some() {
            for (_, reason) in &report.withdrawn {
                eprintln!("{format} case {index} withdrawn: {reason}");
            }
        }
        for name in site.listing() {
            let bytes = site.output(&name).unwrap();
            for secret in &case.secrets {
                assert!(
                    !leaks(&bytes, secret.as_bytes()),
                    "case {index} ({format}) leaked a planted secret\n--- document\n{document}\n--- published\n{}",
                    String::from_utf8_lossy(&bytes)
                );
            }
            if name == "doc" {
                let text = String::from_utf8_lossy(&bytes);
                if [
                    "docker.io/library/nginx",
                    "ghcr.io/acme",
                    "8080:80",
                    "fast",
                    "a1",
                    "web_1",
                    "v1.2.3",
                    "1h30m",
                    "8443",
                    "true",
                ]
                .iter()
                .any(|clear| text.contains(clear))
                {
                    stats.clear_values += 1;
                }
            }
        }
        if site.output("doc").is_some() {
            stats.published += 1;
        } else {
            stats.withdrawn += 1;
        }
    }
    eprintln!("{format}: {stats:?}");
    // Not vacuous: most documents are published and some values are shown.
    assert!(
        stats.published * 10 >= (cases as usize) * 8,
        "{format}: too few documents published: {stats:?}"
    );
    assert!(
        stats.clear_values > 0,
        "{format}: nothing was shown in clear"
    );
    stats
}

#[test]
fn yaml_documents_never_leak_planted_secrets() {
    run_format("yaml", "doc.yml", yaml, true);
}

#[test]
fn json_documents_never_leak_planted_secrets() {
    run_format("json", "doc.json", json, true);
}

#[test]
fn toml_documents_never_leak_planted_secrets() {
    run_format("toml", "doc.toml", toml, false);
}

#[test]
fn env_documents_never_leak_planted_secrets() {
    run_format("env", ".env", env, false);
}
