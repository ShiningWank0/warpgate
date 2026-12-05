//! Bundles: named sets of operations from one target's catalog that a ticket
//! may grant for its lifetime, beyond what the target allows by itself.
//!
//! ```text
//! [bundle package-update]
//! description = Refresh the package lists and update nginx
//! max-duration = 30m
//! operation = refresh-package-lists
//! operation = upgrade-package package=nginx,nginx-common
//! ```
//!
//! An `operation` line names a catalog operation and, optionally, the only
//! values some of its parameters may take (`param=v1,v2`). A parameter left
//! out may take any value its catalog type accepts. A bundle narrows the
//! catalog and never widens it: the gate checks the catalog first, and the
//! bundle's values are only an additional condition.
//!
//! A [`Grant`] is what a ticket carries: the operation lines of one bundle,
//! or of one operation with every argument fixed, copied when the request was
//! filed. It is stored as text, one operation line per line.

use crate::catalog::{Catalog, is_operation_name, is_param_name};
use crate::request::MAX_ARGUMENTS;
use crate::types::parse_duration;

/// Largest bundle text accepted
pub const MAX_BUNDLES_LEN: usize = 256 * 1024;
/// Most bundles per target
pub const MAX_BUNDLES: usize = 64;
/// Most operation lines per bundle or grant
pub const MAX_BUNDLE_OPERATIONS: usize = 32;
/// Most values listed for one parameter
pub const MAX_VALUES: usize = 16;
/// Longest bundle name
pub const MAX_BUNDLE_NAME_LEN: usize = 40;
/// Longest `max-duration`
pub const MAX_BUNDLE_DURATION_SECONDS: u64 = 7 * 86_400;

/// One operation a bundle or grant permits. `values` lists, for some of the
/// operation's parameters, the only values they may take
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantEntry {
    pub operation: String,
    pub values: Vec<(String, Vec<String>)>,
}

impl GrantEntry {
    /// `operation param=v1,v2 ...`, parameters in the order given
    pub fn parse(text: &str) -> Result<Self, String> {
        if !text.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return Err("an operation line must be printable ASCII".into());
        }
        let mut tokens = text.split(' ').filter(|t| !t.is_empty());
        let operation = tokens
            .next()
            .ok_or("an operation line names no operation")?;
        if !is_operation_name(operation) {
            return Err(format!("invalid operation name {operation:?}"));
        }
        let mut values: Vec<(String, Vec<String>)> = vec![];
        for token in tokens {
            if values.len() >= MAX_ARGUMENTS {
                return Err(format!("at most {MAX_ARGUMENTS} parameters"));
            }
            let (param, list) = token
                .split_once('=')
                .ok_or_else(|| format!("{token:?} must be param=value,value"))?;
            if !is_param_name(param) {
                return Err(format!("invalid parameter name {param:?}"));
            }
            if values.iter().any(|(p, _)| p == param) {
                return Err(format!("parameter {param} is listed twice"));
            }
            let list: Vec<String> = list.split(',').map(str::to_owned).collect();
            if list.iter().any(String::is_empty) {
                return Err(format!("parameter {param} has an empty value"));
            }
            if list.len() > MAX_VALUES {
                return Err(format!("at most {MAX_VALUES} values per parameter"));
            }
            for (index, value) in list.iter().enumerate() {
                if list[..index].contains(value) {
                    return Err(format!("parameter {param} lists {value} twice"));
                }
            }
            values.push((param.to_owned(), list));
        }
        Ok(Self {
            operation: operation.to_owned(),
            values,
        })
    }

    /// The line as written in a bundle, the inverse of [`GrantEntry::parse`]
    pub fn text(&self) -> String {
        let mut text = self.operation.clone();
        for (param, list) in &self.values {
            text.push(' ');
            text.push_str(param);
            text.push('=');
            text.push_str(&list.join(","));
        }
        text
    }

    /// Whether the line stays inside the catalog: the operation exists, and
    /// every listed parameter is declared and every listed value is one its
    /// type accepts
    pub fn check(&self, catalog: &Catalog) -> Result<(), String> {
        let operation = catalog
            .operation(&self.operation)
            .ok_or_else(|| format!("{} is not in the catalog", self.operation))?;
        for (param, list) in &self.values {
            let declared = operation
                .params
                .iter()
                .find(|p| &p.name == param)
                .ok_or_else(|| format!("{} takes no parameter {param}", self.operation))?;
            if let Some(value) = list.iter().find(|v| !declared.kind.accepts(v)) {
                return Err(format!(
                    "{value:?} is not a valid {param} for {}",
                    self.operation
                ));
            }
        }
        Ok(())
    }

    /// The listed values of `param`, or `None` when any value is allowed
    pub fn values_of(&self, param: &str) -> Option<&[String]> {
        self.values
            .iter()
            .find(|(p, _)| p == param)
            .map(|(_, list)| list.as_slice())
    }
}

/// What one ticket grants beyond the target's own allowed set
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grant {
    pub entries: Vec<GrantEntry>,
}

impl Grant {
    /// One operation line per line
    pub fn parse(text: &str) -> Result<Self, String> {
        let entries = text
            .lines()
            .map(GrantEntry::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(entries)
    }

    pub fn new(entries: Vec<GrantEntry>) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("a grant names no operation".into());
        }
        if entries.len() > MAX_BUNDLE_OPERATIONS {
            return Err(format!("at most {MAX_BUNDLE_OPERATIONS} operations"));
        }
        for (index, entry) in entries.iter().enumerate() {
            if entries[..index]
                .iter()
                .any(|e| e.operation == entry.operation)
            {
                return Err(format!("operation {} is listed twice", entry.operation));
            }
        }
        Ok(Self { entries })
    }

    /// The text stored with a request and its ticket
    pub fn text(&self) -> String {
        self.entries
            .iter()
            .map(GrantEntry::text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn entry(&self, operation: &str) -> Option<&GrantEntry> {
        self.entries.iter().find(|e| e.operation == operation)
    }

    /// Whether every line stays inside the catalog
    pub fn check(&self, catalog: &Catalog) -> Result<(), String> {
        self.entries
            .iter()
            .try_for_each(|entry| entry.check(catalog))
    }

    /// The grant for one accepted request: its operation with every argument
    /// fixed to the value given
    pub fn single(operation: &str, arguments: &[(&str, String)]) -> Self {
        Self {
            entries: vec![GrantEntry {
                operation: operation.to_owned(),
                values: arguments
                    .iter()
                    .map(|(param, value)| ((*param).to_owned(), vec![value.clone()]))
                    .collect(),
            }],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub name: String,
    pub description: String,
    /// The longest ticket the bundle may be requested for
    pub max_duration_seconds: u64,
    pub grant: Grant,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BundleError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bundles line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for BundleError {}

/// `[a-z0-9][a-z0-9-]*`, at most 40 characters. Never contains `/`, which
/// is kept for the names of bundles proposed by agents
pub fn is_bundle_name(name: &str) -> bool {
    name.len() <= MAX_BUNDLE_NAME_LEN && is_operation_name(name)
}

/// The bundles of one target, in the order written
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bundles {
    pub bundles: Vec<Bundle>,
}

impl Bundles {
    pub fn get(&self, name: &str) -> Option<&Bundle> {
        self.bundles.iter().find(|b| b.name == name)
    }

    /// Parses the text without looking at a catalog; see [`Bundles::check`]
    pub fn parse(text: &str) -> Result<Self, BundleError> {
        if text.len() > MAX_BUNDLES_LEN {
            return Err(BundleError {
                line: 0,
                message: "the bundles are too large".into(),
            });
        }
        let mut bundles: Vec<Bundle> = vec![];
        let mut current: Option<(usize, Draft)> = None;
        for (index, raw) in text.lines().enumerate() {
            let line_number = index + 1;
            let fail = |message: String| BundleError {
                line: line_number,
                message,
            };
            if raw.chars().any(|c| c.is_control() && c != '\t') {
                return Err(fail("control characters are not allowed".into()));
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(header) = line.strip_prefix('[') {
                let name = header
                    .strip_suffix(']')
                    .and_then(|h| h.strip_prefix("bundle "))
                    .map(str::trim)
                    .ok_or_else(|| fail("expected [bundle NAME]".into()))?;
                if !is_bundle_name(name) {
                    return Err(fail(format!("invalid bundle name {name:?}")));
                }
                if let Some((start, draft)) = current.take() {
                    bundles.push(draft.finish(start)?);
                }
                if bundles.iter().any(|b| b.name == name) {
                    return Err(fail(format!("bundle {name} is defined twice")));
                }
                if bundles.len() >= MAX_BUNDLES {
                    return Err(fail(format!("at most {MAX_BUNDLES} bundles")));
                }
                current = Some((line_number, Draft::new(name)));
                continue;
            }
            let Some((_, draft)) = current.as_mut() else {
                return Err(fail("settings must follow a [bundle NAME] header".into()));
            };
            let (key, value) = line
                .split_once('=')
                .map(|(k, v)| (k.trim(), v.trim()))
                .ok_or_else(|| fail("expected KEY = VALUE".into()))?;
            draft.set(key, value).map_err(fail)?;
        }
        if let Some((start, draft)) = current.take() {
            bundles.push(draft.finish(start)?);
        }
        Ok(Self { bundles })
    }

    /// Whether every bundle stays inside the catalog. The first bundle that
    /// does not is named in the error
    pub fn check(&self, catalog: &Catalog) -> Result<(), String> {
        self.bundles.iter().try_for_each(|bundle| {
            bundle
                .grant
                .check(catalog)
                .map_err(|message| format!("bundle {}: {message}", bundle.name))
        })
    }
}

struct Draft {
    name: String,
    description: Option<String>,
    max_duration_seconds: Option<u64>,
    entries: Vec<GrantEntry>,
}

impl Draft {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: None,
            max_duration_seconds: None,
            entries: vec![],
        }
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let filled = match key {
            "description" => self.description.replace(value.to_owned()).is_some(),
            "max-duration" => {
                let seconds = parse_duration(value)
                    .filter(|s| (60..=MAX_BUNDLE_DURATION_SECONDS).contains(s))
                    .ok_or("max-duration must be from 1m to 7d, e.g. 30m")?;
                self.max_duration_seconds.replace(seconds).is_some()
            }
            "operation" => {
                if self.entries.len() >= MAX_BUNDLE_OPERATIONS {
                    return Err(format!("at most {MAX_BUNDLE_OPERATIONS} operations"));
                }
                self.entries.push(GrantEntry::parse(value)?);
                false
            }
            _ => return Err(format!("unknown setting {key:?}")),
        };
        if filled {
            return Err(format!("{key} is set twice"));
        }
        Ok(())
    }

    fn finish(self, line: usize) -> Result<Bundle, BundleError> {
        let fail = |message: String| BundleError { line, message };
        let missing = |key: &str| fail(format!("bundle {} has no {key}", self.name));
        Ok(Bundle {
            description: self.description.ok_or_else(|| missing("description"))?,
            max_duration_seconds: self
                .max_duration_seconds
                .ok_or_else(|| missing("max-duration"))?,
            grant: Grant::new(self.entries)
                .map_err(|message| fail(format!("bundle {}: {message}", self.name)))?,
            name: self.name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = include_str!("../catalog/debian-ubuntu.catalog");
    const GOOD: &str = "\
# comment
[bundle package-update]
description = Refresh the lists and update nginx
max-duration = 30m
operation = refresh-package-lists
operation = upgrade-package package=nginx,nginx-common

[bundle restart-web]
description = Restart the web server
max-duration = 10m
operation = restart-unit unit=nginx.service
";

    #[test]
    fn parses_and_checks() {
        let bundles = Bundles::parse(GOOD).unwrap();
        assert_eq!(bundles.bundles.len(), 2);
        let update = bundles.get("package-update").unwrap();
        assert_eq!(update.max_duration_seconds, 1800);
        assert_eq!(
            update.grant.text(),
            "refresh-package-lists\nupgrade-package package=nginx,nginx-common"
        );
        assert_eq!(Grant::parse(&update.grant.text()).unwrap(), update.grant);
        let catalog = Catalog::parse(CATALOG).unwrap();
        assert_eq!(bundles.check(&catalog), Ok(()));
    }

    #[test]
    fn rejects_mistakes() {
        for (from, to) in [
            ("[bundle package-update]", "[bundle Package-Update]"),
            ("[bundle package-update]", "[bundle agent/x]"),
            ("[bundle package-update]", "[bundle restart-web]"),
            ("max-duration = 30m", "max-duration = 30s"),
            ("max-duration = 30m", "max-duration = 8d"),
            ("max-duration = 30m", ""),
            ("description = Restart the web server", ""),
            (
                "max-duration = 10m",
                "max-duration = 10m\nmax-duration = 5m",
            ),
            ("operation = refresh-package-lists", "operation = "),
            ("operation = refresh-package-lists", "operation = X"),
            (
                "operation = refresh-package-lists",
                "operation = refresh-package-lists\noperation = refresh-package-lists",
            ),
            ("package=nginx,nginx-common", "package=nginx,,nginx-common"),
            ("package=nginx,nginx-common", "package=nginx,nginx"),
            ("package=nginx,nginx-common", "package=nginx package=x"),
            ("package=nginx,nginx-common", "Package=nginx"),
            ("package=nginx,nginx-common", "package"),
            ("description = Restart the web server", "colour = blue"),
        ] {
            let text = GOOD.replacen(from, to, 1);
            assert!(Bundles::parse(&text).is_err(), "{from} -> {to}");
        }
        assert!(Bundles::parse("operation = uptime").is_err());
        assert!(Bundles::parse("[bundle x]\ndescription = a\u{7}b").is_err());
    }

    #[test]
    fn a_bundle_outside_the_catalog_fails_the_check() {
        let catalog = Catalog::parse(CATALOG).unwrap();
        for line in [
            "no-such-operation",
            "upgrade-package colour=blue",
            "upgrade-package package=nginx-",
            "restart-unit unit=getty@tty1.service",
            "unit-logs lines=501",
        ] {
            let text =
                format!("[bundle b]\ndescription = d\nmax-duration = 5m\noperation = {line}\n");
            let bundles = Bundles::parse(&text).unwrap();
            assert!(bundles.check(&catalog).is_err(), "{line}");
        }
    }

    #[test]
    fn a_single_operation_fixes_every_argument() {
        let grant = Grant::single(
            "unit-logs",
            &[("unit", "a.service".into()), ("lines", "5".into())],
        );
        assert_eq!(grant.text(), "unit-logs unit=a.service lines=5");
        assert_eq!(Grant::parse(&grant.text()).unwrap(), grant);
        assert!(Grant::parse("").is_err());
    }
}
