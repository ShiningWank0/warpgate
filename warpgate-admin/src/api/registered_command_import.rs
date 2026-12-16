//! Registered commands to and from a file (fork addition). The file holds the
//! definitions only: no ids, roles or target limits. An import matches
//! commands by name, adds the new ones and updates the changed ones in place,
//! and leaves every command the file does not name as it is.
//!
//! A preview classifies the file against the stored commands without writing
//! anything and returns a digest of what it showed. An import classifies it
//! again with the same function inside its transaction and writes only when
//! the digest is the same and no definition is refused.

use std::collections::HashMap;

use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, Set, SqlErr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_db_entities::{RegisteredCommand, begin_write};

use super::AdminContext;
use super::limited_json::LimitedJson;
use super::registered_commands::{RegisteredCommandData, TargetLimit, audit_command, stored_limit};

/// The version of the file format written and read
const FILE_VERSION: u32 = 1;
/// Largest file accepted, in bytes
pub(super) const IMPORT_FILE_LIMIT: usize = 1024 * 1024;
/// Most commands one file may hold
const MAX_IMPORT_COMMANDS: usize = 2000;
/// Largest request body: room for a file of [`IMPORT_FILE_LIMIT`] bytes whose
/// line breaks, tabs, quotes and backslashes take two bytes each in a JSON
/// string, and for the digest
pub(super) const IMPORT_BODY_LIMIT: usize = 2 * IMPORT_FILE_LIMIT + 4096;
/// Characters in a digest: 128 bits in lower-case hex
const DIGEST_CHARS: usize = 32;

/// A command as an administrator defines it, as in a file
#[derive(Object, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CommandDefinition {
    name: String,
    #[serde(default)]
    description: String,
    program: String,
    #[serde(default)]
    args: String,
    #[serde(default)]
    params: String,
}

impl CommandDefinition {
    fn from_row(row: &RegisteredCommand::Model) -> Self {
        Self {
            name: row.name.clone(),
            description: row.description.clone(),
            program: row.program.clone(),
            args: row.args.clone(),
            params: row.params.clone(),
        }
    }

    /// The reason the definition is refused: the check every save makes
    fn check(&self) -> Result<(), String> {
        RegisteredCommandData {
            name: self.name.clone(),
            description: self.description.clone(),
            program: self.program.clone(),
            args: self.args.clone(),
            params: self.params.clone(),
            all_targets: None,
            target_ids: None,
        }
        .check()
    }
}

/// The file: every command, sorted by name
#[derive(Object, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct CommandFile {
    version: u32,
    commands: Vec<CommandDefinition>,
}

/// Reads a file strictly: an unknown version or field, or too many commands,
/// refuses all of it
fn parse_file(text: &str) -> Result<Vec<CommandDefinition>, String> {
    #[derive(Deserialize)]
    struct Header {
        version: u32,
    }
    if text.len() > IMPORT_FILE_LIMIT {
        return Err("the file is larger than 1 MiB".into());
    }
    let header: Header =
        serde_json::from_str(text).map_err(|error| format!("not a command file: {error}"))?;
    if header.version != FILE_VERSION {
        return Err(format!(
            "unsupported version {}; version {FILE_VERSION} is read",
            header.version
        ));
    }
    let file: CommandFile =
        serde_json::from_str(text).map_err(|error| format!("not a command file: {error}"))?;
    if file.commands.len() > MAX_IMPORT_COMMANDS {
        return Err(format!("at most {MAX_IMPORT_COMMANDS} commands"));
    }
    Ok(file.commands)
}

/// A stored command whose name is in the file with another definition
#[derive(Debug, PartialEq, Eq)]
struct Change {
    id: Uuid,
    current: CommandDefinition,
    wanted: CommandDefinition,
}

#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    name: String,
    reason: String,
}

/// What an import of a file does, each list sorted by name
#[derive(Debug, Default, PartialEq, Eq)]
struct ImportPlan {
    added: Vec<CommandDefinition>,
    changed: Vec<Change>,
    /// Id and name
    unchanged: Vec<(Uuid, String)>,
    refused: Vec<Refusal>,
}

/// Matches the file's commands to the stored ones by name
fn classify(file: Vec<CommandDefinition>, stored: &[(Uuid, CommandDefinition)]) -> ImportPlan {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for command in &file {
        *counts.entry(command.name.clone()).or_default() += 1;
    }
    let mut plan = ImportPlan::default();
    let mut repeated: Vec<(String, usize)> = counts
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(name, count)| (name.clone(), *count))
        .collect();
    repeated.sort();
    plan.refused
        .extend(repeated.into_iter().map(|(name, count)| Refusal {
            name,
            reason: format!("appears {count} times in the file"),
        }));
    let stored: HashMap<&str, &(Uuid, CommandDefinition)> = stored
        .iter()
        .map(|entry| (entry.1.name.as_str(), entry))
        .collect();
    let once = file
        .into_iter()
        .filter(|command| counts.get(&command.name) == Some(&1));
    for wanted in once {
        if let Err(reason) = wanted.check() {
            plan.refused.push(Refusal {
                name: wanted.name,
                reason,
            });
            continue;
        }
        match stored.get(wanted.name.as_str()) {
            None => plan.added.push(wanted),
            Some((id, current)) if *current == wanted => {
                plan.unchanged.push((*id, wanted.name));
            }
            Some((id, current)) => plan.changed.push(Change {
                id: *id,
                current: current.clone(),
                wanted,
            }),
        }
    }
    plan.added.sort_by(|a, b| a.name.cmp(&b.name));
    plan.changed
        .sort_by(|a, b| a.wanted.name.cmp(&b.wanted.name));
    plan.unchanged.sort_by(|a, b| a.1.cmp(&b.1));
    plan.refused.sort_by(|a, b| a.name.cmp(&b.name));
    plan
}

fn put(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn put_definition(hasher: &mut Sha256, command: &CommandDefinition) {
    put(hasher, command.name.as_bytes());
    put(hasher, command.description.as_bytes());
    put(hasher, command.program.as_bytes());
    put(hasher, command.args.as_bytes());
    put(hasher, command.params.as_bytes());
}

/// A digest of everything a plan says, the ids of the stored commands it
/// names included, in [`DIGEST_CHARS`] lower-case hex characters: the first
/// 128 bits of SHA-256 over an unambiguous encoding (every string and list
/// prefixed with its length)
fn digest(plan: &ImportPlan) -> String {
    let mut h = Sha256::new();
    put(&mut h, b"warpgate command import v1");
    h.update((plan.added.len() as u64).to_le_bytes());
    for command in &plan.added {
        put_definition(&mut h, command);
    }
    h.update((plan.changed.len() as u64).to_le_bytes());
    for change in &plan.changed {
        h.update(change.id.as_bytes());
        put_definition(&mut h, &change.current);
        put_definition(&mut h, &change.wanted);
    }
    h.update((plan.unchanged.len() as u64).to_le_bytes());
    for (id, name) in &plan.unchanged {
        h.update(id.as_bytes());
        put(&mut h, name.as_bytes());
    }
    h.update((plan.refused.len() as u64).to_le_bytes());
    for refusal in &plan.refused {
        put(&mut h, refusal.name.as_bytes());
        put(&mut h, refusal.reason.as_bytes());
    }
    let full = h.finalize();
    hex::encode(
        full.iter()
            .take(DIGEST_CHARS / 2)
            .copied()
            .collect::<Vec<u8>>(),
    )
}

/// Every stored command, as `classify` takes them
async fn stored_commands(
    db: &impl sea_orm::ConnectionTrait,
) -> Result<
    (
        Vec<(Uuid, CommandDefinition)>,
        HashMap<Uuid, RegisteredCommand::Model>,
    ),
    WarpgateError,
> {
    let rows = RegisteredCommand::Entity::find().all(db).await?;
    let definitions = rows
        .iter()
        .map(|row| (row.id, CommandDefinition::from_row(row)))
        .collect();
    let rows = rows.into_iter().map(|row| (row.id, row)).collect();
    Ok((definitions, rows))
}

#[derive(Object)]
struct CommandImportRequest {
    /// The file's text
    file: String,
}

#[derive(Object)]
struct CommandImportApplyRequest {
    /// The file's text, as previewed
    file: String,
    /// The `digest` of the preview
    digest: String,
}

#[derive(Object)]
struct CommandImportChange {
    current: CommandDefinition,
    wanted: CommandDefinition,
}

#[derive(Object)]
struct CommandImportRefusal {
    name: String,
    reason: String,
}

/// What an import of the file would do, each list sorted by name
#[derive(Object)]
struct CommandImportPreview {
    /// Commands the import would add
    added: Vec<CommandDefinition>,
    /// Commands it would update
    changed: Vec<CommandImportChange>,
    /// Names of commands the file defines as they are
    unchanged: Vec<String>,
    /// Definitions refused; with any, the import writes nothing
    refused: Vec<CommandImportRefusal>,
    /// What the preview showed, for the import
    digest: String,
}

impl CommandImportPreview {
    fn new(plan: ImportPlan) -> Self {
        let digest = digest(&plan);
        Self {
            added: plan.added,
            changed: plan
                .changed
                .into_iter()
                .map(|change| CommandImportChange {
                    current: change.current,
                    wanted: change.wanted,
                })
                .collect(),
            unchanged: plan.unchanged.into_iter().map(|(_, name)| name).collect(),
            refused: plan
                .refused
                .into_iter()
                .map(|refusal| CommandImportRefusal {
                    name: refusal.name,
                    reason: refusal.reason,
                })
                .collect(),
            digest,
        }
    }
}

#[derive(Object)]
struct CommandImportResult {
    created: u32,
    updated: u32,
}

#[derive(ApiResponse)]
enum ExportResponse {
    #[oai(status = 200)]
    Ok(Json<CommandFile>),
}

#[derive(ApiResponse)]
enum PreviewResponse {
    #[oai(status = 200)]
    Ok(Json<CommandImportPreview>),
    /// The file is refused as a whole; the body says why
    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
enum ImportResponse {
    #[oai(status = 200)]
    Ok(Json<CommandImportResult>),
    /// The file or a definition in it is refused; nothing was written
    #[oai(status = 400)]
    BadRequest(Json<String>),
    /// The import would differ from the preview; nothing was written
    #[oai(status = 409)]
    Conflict(Json<String>),
}

const CHANGED_SINCE_PREVIEW: &str = "the commands changed since the preview; preview again";

pub struct Api;

#[OpenApi]
impl Api {
    /// Every registered command's definition, sorted by name
    #[oai(
        path = "/commands/export",
        method = "get",
        operation_id = "export_registered_commands"
    )]
    async fn api_export(&self, admin: AdminContext) -> Result<ExportResponse, WarpgateError> {
        let (mut commands, _) = stored_commands(&admin.services().db).await?;
        commands.sort_by(|a, b| a.1.name.cmp(&b.1.name));
        Ok(ExportResponse::Ok(Json(CommandFile {
            version: FILE_VERSION,
            commands: commands.into_iter().map(|(_, command)| command).collect(),
        })))
    }

    /// What an import of the file would do, without writing anything
    #[oai(
        path = "/commands/import/preview",
        method = "post",
        operation_id = "preview_registered_command_import"
    )]
    async fn api_preview(
        &self,
        admin: AdminContext,
        body: LimitedJson<CommandImportRequest, IMPORT_BODY_LIMIT>,
    ) -> Result<PreviewResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        let file = match parse_file(&body.0.file) {
            Ok(file) => file,
            Err(message) => return Ok(PreviewResponse::BadRequest(Json(message))),
        };
        let (stored, _) = stored_commands(&admin.services().db).await?;
        Ok(PreviewResponse::Ok(Json(CommandImportPreview::new(
            classify(file, &stored),
        ))))
    }

    /// Imports the file as previewed: adds the new commands and updates the
    /// changed ones, keeping their ids, roles and target limits
    #[oai(
        path = "/commands/import",
        method = "post",
        operation_id = "import_registered_commands"
    )]
    async fn api_import(
        &self,
        admin: AdminContext,
        body: LimitedJson<CommandImportApplyRequest, IMPORT_BODY_LIMIT>,
    ) -> Result<ImportResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        let LimitedJson(CommandImportApplyRequest {
            file,
            digest: shown,
        }) = body;
        let file = match parse_file(&file) {
            Ok(file) => file,
            Err(message) => return Ok(ImportResponse::BadRequest(Json(message))),
        };
        let txn = begin_write(&admin.services().db).await?;
        let (stored, mut rows) = stored_commands(&txn).await?;
        let plan = classify(file, &stored);
        if digest(&plan) != shown {
            return Ok(ImportResponse::Conflict(Json(CHANGED_SINCE_PREVIEW.into())));
        }
        if !plan.refused.is_empty() {
            return Ok(ImportResponse::BadRequest(Json(format!(
                "refused definitions: {}; nothing was written",
                plan.refused.len()
            ))));
        }
        let result = CommandImportResult {
            created: plan.added.len() as u32,
            updated: plan.changed.len() as u32,
        };
        let mut written = vec![];
        for command in plan.added {
            let row = RegisteredCommand::ActiveModel {
                id: Set(Uuid::new_v4()),
                name: Set(command.name),
                description: Set(command.description),
                program: Set(command.program),
                args: Set(command.args),
                params: Set(command.params),
                all_targets: Set(true),
            };
            let row = match row.insert(&txn).await {
                Ok(row) => row,
                Err(error) => return name_taken(error),
            };
            let limit = TargetLimit {
                all_targets: true,
                targets: vec![],
            };
            written.push(("created", row, limit));
        }
        for change in plan.changed {
            let Some(before) = rows.remove(&change.id) else {
                return Err(WarpgateError::InconsistentState(
                    "a changed command is not stored".into(),
                ));
            };
            // The limit and the role assignments stay as they are
            let limit = stored_limit(&txn, &before).await?;
            let mut row: RegisteredCommand::ActiveModel = before.into();
            row.description = Set(change.wanted.description);
            row.program = Set(change.wanted.program);
            row.args = Set(change.wanted.args);
            row.params = Set(change.wanted.params);
            let row = row.update(&txn).await?;
            written.push(("updated", row, limit));
        }
        txn.commit().await?;
        for (action, row, limit) in &written {
            audit_command(&admin, action, row, limit);
        }
        Ok(ImportResponse::Ok(Json(result)))
    }
}

/// A command added since the preview took a name the import adds
fn name_taken(error: sea_orm::DbErr) -> Result<ImportResponse, WarpgateError> {
    if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) {
        Ok(ImportResponse::Conflict(Json(CHANGED_SINCE_PREVIEW.into())))
    } else {
        Err(error.into())
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{
        Change, CommandDefinition, ImportPlan, MAX_IMPORT_COMMANDS, Refusal, classify, digest,
        parse_file,
    };

    fn definition(name: &str, program: &str) -> CommandDefinition {
        CommandDefinition {
            name: name.into(),
            description: String::new(),
            program: program.into(),
            args: String::new(),
            params: String::new(),
        }
    }

    fn file(commands: &str) -> String {
        format!(r#"{{"version": 1, "commands": [{commands}]}}"#)
    }

    #[test]
    fn reads_a_file_with_the_optional_fields_left_out() {
        let commands = parse_file(&file(
            r#"{"name": "uptime", "program": "/usr/bin/uptime"},
            {"name": "status", "description": "d", "program": "/usr/bin/systemctl",
             "args": "status {unit}", "params": "unit = unit"}"#,
        ))
        .unwrap();
        assert_eq!(commands[0], definition("uptime", "/usr/bin/uptime"));
        assert_eq!(commands[1].params, "unit = unit");
        // Both pass the check every save makes
        assert!(commands.iter().all(|command| command.check().is_ok()));
    }

    #[test]
    fn refuses_a_file_as_a_whole() {
        let unknown_field = file(r#"{"name": "a", "program": "/bin/a", "target_ids": []}"#);
        let too_many =
            file(&vec![r#"{"name": "a", "program": "/bin/a"}"#; MAX_IMPORT_COMMANDS + 1].join(","));
        for text in [
            "not json",
            "[]",
            r#"{"commands": []}"#,
            r#"{"version": 2, "commands": []}"#,
            r#"{"version": 1, "commands": [], "roles": []}"#,
            unknown_field.as_str(),
            r#"{"version": 1, "commands": [{"program": "/bin/a"}]}"#,
            too_many.as_str(),
        ] {
            assert!(parse_file(text).is_err(), "{text}");
        }
        let large = format!("{}{}", file(""), " ".repeat(super::IMPORT_FILE_LIMIT));
        assert_eq!(
            parse_file(&large),
            Err("the file is larger than 1 MiB".into())
        );
        let version = parse_file(r#"{"version": 2, "anything": true}"#).unwrap_err();
        assert!(version.starts_with("unsupported version 2"), "{version}");
    }

    #[test]
    fn classifies_by_name() {
        let (kept, changed, unchanged) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let stored = vec![
            (kept, definition("not-in-file", "/bin/a")),
            (changed, definition("changed", "/bin/old")),
            (unchanged, definition("same", "/bin/same")),
        ];
        let plan = classify(
            vec![
                definition("same", "/bin/same"),
                definition("new-b", "/bin/b"),
                definition("changed", "/bin/new"),
                definition("new-a", "/bin/a"),
                definition("Bad", "/bin/a"),
                definition("twice", "/bin/a"),
                definition("twice", "/bin/b"),
                definition("relative", "bin/a"),
            ],
            &stored,
        );
        assert_eq!(
            plan.added,
            vec![definition("new-a", "/bin/a"), definition("new-b", "/bin/b")]
        );
        assert_eq!(
            plan.changed,
            vec![Change {
                id: changed,
                current: definition("changed", "/bin/old"),
                wanted: definition("changed", "/bin/new"),
            }]
        );
        assert_eq!(plan.unchanged, vec![(unchanged, "same".to_owned())]);
        let refused: Vec<&str> = plan.refused.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(refused, vec!["Bad", "relative", "twice"]);
        assert_eq!(plan.refused[2].reason, "appears 2 times in the file");
    }

    #[test]
    fn a_description_alone_is_a_change() {
        let id = Uuid::new_v4();
        let mut wanted = definition("a", "/bin/a");
        wanted.description = "new".into();
        let plan = classify(vec![wanted], &[(id, definition("a", "/bin/a"))]);
        assert_eq!(plan.changed.len(), 1);
    }

    #[test]
    fn the_digest_follows_the_plan() {
        let id = Uuid::new_v4();
        let stored = vec![(id, definition("a", "/bin/a"))];
        let file = vec![definition("a", "/bin/a"), definition("b", "/bin/b")];
        let base = digest(&classify(file.clone(), &stored));
        assert_eq!(base, digest(&classify(file.clone(), &stored)));
        assert_eq!(base.len(), super::DIGEST_CHARS);
        // Another admin changed a command the file names, or replaced it
        let others = [
            vec![(id, definition("a", "/bin/other"))],
            vec![(Uuid::new_v4(), definition("a", "/bin/a"))],
            vec![
                (id, definition("a", "/bin/a")),
                (Uuid::new_v4(), definition("b", "/bin/b")),
            ],
        ];
        for stored in others {
            assert_ne!(base, digest(&classify(file.clone(), &stored)));
        }
        // A command the file does not name changes nothing
        let mut more = stored.clone();
        more.push((Uuid::new_v4(), definition("c", "/bin/c")));
        assert_eq!(base, digest(&classify(file, &more)));
        assert_ne!(digest(&ImportPlan::default()), base);
        let refused = ImportPlan {
            refused: vec![Refusal {
                name: "a".into(),
                reason: "r".into(),
            }],
            ..ImportPlan::default()
        };
        assert_ne!(digest(&refused), digest(&ImportPlan::default()));
    }
}
