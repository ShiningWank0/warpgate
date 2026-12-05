//! Tickets that grant named operations beyond a target's own allowed set
//! (docs/named-operations.md): what a request may ask for, the copy of it
//! the request and its ticket keep, and the check at activation.
//!
//! What is stored is the grant text (`warpgate_named_ops::Grant`), copied
//! from the target's bundle or built from one accepted operation when the
//! request is filed. The approver approves exactly that text. A later edit of
//! the bundle never changes it; activation refuses when the target no longer
//! offers the same grant.

use warpgate_common::{SshNamedOperations, TargetOptions};
use warpgate_db_entities::Target;
use warpgate_named_ops::{Allowed, Bundles, Catalog, Class, Grant, decide};

/// What a request asks for beyond the target's own set
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantAsk {
    /// A bundle of the target, by name
    Bundle(String),
    /// One operation with every argument, `name key=value ...`
    Operation(String),
}

/// A grant ready to be stored with a request
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedGrant {
    /// `Grant::text`
    pub text: String,
    /// The bundle's name; `None` for one operation
    pub label: Option<String>,
    /// The longest ticket for it: the bundle's `max-duration` and the
    /// target's `max_elevation_seconds`, whichever is lower
    pub max_seconds: i64,
}

/// Why a grant cannot be asked for or used. Each has a stable code for the
/// agent (see docs/agent-accounts.md)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRefusal {
    /// The target has no named operations, or its catalog does not load
    NotElevatable,
    /// No bundle of that name on the target, or the bundle does not stay
    /// inside the catalog
    UnknownBundle,
    /// The operation request is malformed or not accepted by the catalog
    InvalidOperation,
    /// At activation: the target no longer offers the approved grant
    Changed,
}

impl GrantRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotElevatable => "not_elevatable",
            Self::UnknownBundle => "unknown_bundle",
            Self::InvalidOperation => "invalid_operation",
            Self::Changed => "grant_changed",
        }
    }

    /// `code: sentence`, a fixed text with nothing from the request in it
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotElevatable => {
                "not_elevatable: Operations cannot be requested for this target."
            }
            Self::UnknownBundle => "unknown_bundle: The target has no such bundle.",
            Self::InvalidOperation => {
                "invalid_operation: The operation is not in the target's catalog, or its arguments do not fit."
            }
            Self::Changed => {
                "grant_changed: The target no longer offers what was approved; file a new request."
            }
        }
    }
}

/// The named operations of a target, if it is an SSH target with a catalog
pub fn named_operations_of(target: &Target::Model) -> Option<SshNamedOperations> {
    match serde_json::from_value::<TargetOptions>(target.options.clone()).ok()? {
        TargetOptions::Ssh(options) => options.named_operations,
        _ => None,
    }
}

/// The grant `ask` stands for on a target with these named operations
pub fn resolve(ops: &SshNamedOperations, ask: &GrantAsk) -> Result<ResolvedGrant, GrantRefusal> {
    let catalog = Catalog::parse(&ops.catalog).map_err(|_| GrantRefusal::NotElevatable)?;
    match ask {
        GrantAsk::Bundle(name) => {
            let bundles = Bundles::parse(&ops.bundles).map_err(|_| GrantRefusal::UnknownBundle)?;
            let bundle = bundles.get(name).ok_or(GrantRefusal::UnknownBundle)?;
            bundle
                .grant
                .check(&catalog)
                .map_err(|_| GrantRefusal::UnknownBundle)?;
            let bundle_max = i64::try_from(bundle.max_duration_seconds).unwrap_or(i64::MAX);
            Ok(ResolvedGrant {
                text: bundle.grant.text(),
                label: Some(bundle.name.clone()),
                max_seconds: bundle_max.min(ops.max_elevation_seconds),
            })
        }
        GrantAsk::Operation(request) => {
            // Every operation is permitted here: this only checks the request
            // against the catalog. Whether it may run is the approver's call
            let names: Vec<String> = catalog.operations.iter().map(|o| o.name.clone()).collect();
            let invocation = decide(
                &catalog,
                request.as_bytes(),
                &Allowed {
                    read: true,
                    granted: &names,
                    ticket: None,
                },
            )
            .map_err(|_| GrantRefusal::InvalidOperation)?;
            let grant = Grant::single(&invocation.operation.name, &invocation.arguments);
            Ok(ResolvedGrant {
                text: grant.text(),
                label: None,
                max_seconds: ops.max_elevation_seconds,
            })
        }
    }
}

/// At activation: the longest ticket for an approved grant, or
/// [`GrantRefusal::Changed`] when the target no longer offers exactly the
/// grant that was approved (the bundle was edited or removed, or the
/// catalog no longer accepts it)
pub fn recheck(
    ops: Option<&SshNamedOperations>,
    text: &str,
    label: Option<&str>,
) -> Result<i64, GrantRefusal> {
    let ops = ops.ok_or(GrantRefusal::Changed)?;
    let catalog = Catalog::parse(&ops.catalog).map_err(|_| GrantRefusal::Changed)?;
    let grant = Grant::parse(text).map_err(|_| GrantRefusal::Changed)?;
    grant.check(&catalog).map_err(|_| GrantRefusal::Changed)?;
    match label {
        Some(name) => {
            let now = resolve(ops, &GrantAsk::Bundle(name.to_owned()))
                .map_err(|_| GrantRefusal::Changed)?;
            if now.text == text {
                Ok(now.max_seconds)
            } else {
                Err(GrantRefusal::Changed)
            }
        }
        None => {
            // One operation with every argument fixed: still exactly that
            let [entry] = grant.entries.as_slice() else {
                return Err(GrantRefusal::Changed);
            };
            let request = canonical_request(entry).ok_or(GrantRefusal::Changed)?;
            let now =
                resolve(ops, &GrantAsk::Operation(request)).map_err(|_| GrantRefusal::Changed)?;
            if now.text == text {
                Ok(now.max_seconds)
            } else {
                Err(GrantRefusal::Changed)
            }
        }
    }
}

/// The request a single-operation grant was built from: every parameter has
/// exactly one value
fn canonical_request(entry: &warpgate_named_ops::GrantEntry) -> Option<String> {
    let mut text = entry.operation.clone();
    for (param, values) in &entry.values {
        let [value] = values.as_slice() else {
            return None;
        };
        text.push(' ');
        text.push_str(param);
        text.push('=');
        text.push_str(value);
    }
    Some(text)
}

/// The grant as stored, parsed for a session. Anything that does not parse
/// grants nothing
pub fn parse_stored(text: Option<&str>) -> Option<Grant> {
    Grant::parse(text?).ok()
}

/// One operation of a target's catalog, as an agent sees it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationInfo {
    pub name: String,
    pub description: String,
    pub change: bool,
    /// `(name, type)`, the type as written in the catalog
    pub params: Vec<(String, String)>,
    /// Runs without a ticket grant
    pub standing: bool,
}

/// One bundle of a target, as an agent sees it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInfo {
    pub name: String,
    pub description: String,
    pub max_seconds: i64,
    /// Operation lines, `operation param=v1,v2`
    pub operations: Vec<String>,
}

/// What can be run or requested on a target: its operations and the bundles
/// that stay inside its catalog. `None` when the target has no named
/// operations or its catalog does not load
pub fn requestable(ops: &SshNamedOperations) -> Option<(Vec<OperationInfo>, Vec<BundleInfo>)> {
    let catalog = Catalog::parse(&ops.catalog).ok()?;
    let operations = catalog
        .operations
        .iter()
        .map(|op| OperationInfo {
            name: op.name.clone(),
            description: op.description.clone(),
            change: op.class == Class::Change,
            params: op
                .params
                .iter()
                .map(|p| (p.name.clone(), p.kind.to_string()))
                .collect(),
            standing: op.class == Class::Read || ops.allow_change.contains(&op.name),
        })
        .collect();
    let bundles = Bundles::parse(&ops.bundles)
        .map(|b| b.bundles)
        .unwrap_or_default()
        .into_iter()
        .filter(|b| b.grant.check(&catalog).is_ok())
        .map(|b| BundleInfo {
            max_seconds: i64::try_from(b.max_duration_seconds)
                .unwrap_or(i64::MAX)
                .min(ops.max_elevation_seconds),
            operations: b.grant.entries.iter().map(|e| e.text()).collect(),
            name: b.name,
            description: b.description,
        })
        .collect();
    Some((operations, bundles))
}

/// The lines an approver sees for a stored grant: one per operation
pub fn grant_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

/// A grant on one line, for chat: `bundle: op; op param=v` or the operation
pub fn grant_summary(text: &str, label: Option<&str>) -> String {
    let lines = grant_lines(text).join("; ");
    match label {
        Some(label) => format!("{label}: {lines}"),
        None => lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = include_str!("../../warpgate-named-ops/catalog/debian-ubuntu.catalog");
    const BUNDLES: &str = "\
[bundle package-update]
description = Refresh and update nginx
max-duration = 2h
operation = refresh-package-lists
operation = upgrade-package package=nginx
";

    fn ops() -> SshNamedOperations {
        SshNamedOperations {
            catalog: CATALOG.into(),
            allow_change: vec!["restart-unit".into()],
            bundles: BUNDLES.into(),
            max_elevation_seconds: 1800,
        }
    }

    #[test]
    fn a_bundle_resolves_to_its_lines_and_the_lower_limit() {
        let resolved = resolve(&ops(), &GrantAsk::Bundle("package-update".into())).unwrap();
        assert_eq!(
            resolved.text,
            "refresh-package-lists\nupgrade-package package=nginx"
        );
        assert_eq!(resolved.label.as_deref(), Some("package-update"));
        assert_eq!(resolved.max_seconds, 1800);
        assert_eq!(
            resolve(&ops(), &GrantAsk::Bundle("nope".into())),
            Err(GrantRefusal::UnknownBundle)
        );
    }

    #[test]
    fn one_operation_is_fixed_to_its_arguments() {
        let resolved = resolve(
            &ops(),
            &GrantAsk::Operation("upgrade-package package=openssl".into()),
        )
        .unwrap();
        assert_eq!(resolved.text, "upgrade-package package=openssl");
        assert_eq!(resolved.label, None);
        for bad in [
            "upgrade-package package=openssl;id",
            "upgrade-package",
            "no-such-operation",
            "upgrade-package package=a package=b",
        ] {
            assert_eq!(
                resolve(&ops(), &GrantAsk::Operation(bad.into())),
                Err(GrantRefusal::InvalidOperation),
                "{bad}"
            );
        }
    }

    #[test]
    fn activation_refuses_a_changed_grant() {
        let ops = ops();
        let approved = resolve(&ops, &GrantAsk::Bundle("package-update".into())).unwrap();
        assert_eq!(
            recheck(Some(&ops), &approved.text, Some("package-update")),
            Ok(1800)
        );
        let mut edited = ops.clone();
        edited.bundles = BUNDLES.replace("package=nginx", "package=nginx,openssl");
        assert_eq!(
            recheck(Some(&edited), &approved.text, Some("package-update")),
            Err(GrantRefusal::Changed)
        );
        let mut removed = ops.clone();
        removed.bundles = String::new();
        assert_eq!(
            recheck(Some(&removed), &approved.text, Some("package-update")),
            Err(GrantRefusal::Changed)
        );
        assert_eq!(
            recheck(None, &approved.text, Some("package-update")),
            Err(GrantRefusal::Changed)
        );

        let single = resolve(
            &ops,
            &GrantAsk::Operation("upgrade-package package=curl".into()),
        )
        .unwrap();
        assert_eq!(recheck(Some(&ops), &single.text, None), Ok(1800));
        let mut narrower = ops.clone();
        narrower.catalog =
            CATALOG.replace("[operation upgrade-package]", "[operation upgrade-pkg]");
        assert_eq!(
            recheck(Some(&narrower), &single.text, None),
            Err(GrantRefusal::Changed)
        );
        // A stored text that is not a single fixed operation is refused
        assert_eq!(
            recheck(Some(&ops), "upgrade-package package=a,b", None),
            Err(GrantRefusal::Changed)
        );
    }

    #[test]
    fn the_listing_marks_what_runs_without_a_ticket() {
        let (operations, bundles) = requestable(&ops()).unwrap();
        let standing = |name: &str| operations.iter().find(|o| o.name == name).unwrap().standing;
        assert!(standing("uptime"));
        assert!(standing("restart-unit"));
        assert!(!standing("upgrade-package"));
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].max_seconds, 1800);
    }
}
