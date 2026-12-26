//! Registered commands and what each role allows on its targets (fork
//! addition). Listing is open to every administrator; every change needs the
//! permission to edit roles and is audited.
//!
//! A role's command settings can be changed even when a provider (GitOps)
//! manages the role: they are not part of any provider's resources.

use std::collections::{HashMap, HashSet};

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
    SqlErr,
};
use uuid::Uuid;
use warpgate_common::{AdminPermission, RoleId, TargetId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{
    CommandTarget, RegisteredCommand, Role, RoleCommand, Target, begin_write,
};
use warpgate_named_ops::Command;

use super::AdminContext;

/// Longest description accepted
const MAX_DESCRIPTION_LEN: usize = 1000;
/// Longest `args` or `params` text accepted
const MAX_DEFINITION_LEN: usize = 8192;
/// Most targets one command may be limited to
const MAX_COMMAND_TARGETS: usize = 1000;
/// Most registered commands one role may be assigned
const MAX_ROLE_COMMANDS: usize = 1000;

#[derive(Object)]
struct RegisteredCommandView {
    id: Uuid,
    /// What a request starts with
    name: String,
    description: String,
    /// Absolute path of the program
    program: String,
    /// Argument template: elements separated by spaces, `{param}` after an
    /// optional literal prefix
    args: String,
    /// One `name = type` per line
    params: String,
    /// Roles the command is assigned to, by name
    roles: Vec<RegisteredCommandRole>,
    /// Runs on every target of its roles. Off: only on `targets`, and on
    /// none when it is empty
    all_targets: bool,
    /// The targets it is limited to, by name (empty with `all_targets`)
    targets: Vec<RegisteredCommandTarget>,
}

#[derive(Object, Clone)]
struct RegisteredCommandRole {
    id: RoleId,
    name: String,
}

#[derive(Object, Clone)]
struct RegisteredCommandTarget {
    id: TargetId,
    name: String,
}

impl RegisteredCommandView {
    fn new(
        row: RegisteredCommand::Model,
        roles: Vec<RegisteredCommandRole>,
        targets: Vec<RegisteredCommandTarget>,
    ) -> Self {
        Self {
            id: row.id,
            name: row.name,
            description: row.description,
            program: row.program,
            args: row.args,
            params: row.params,
            roles,
            all_targets: row.all_targets,
            targets,
        }
    }
}

/// The targets each limited command is limited to, sorted by name: two
/// queries however many commands there are. `command` limits it to one
/// command.
async fn command_targets(
    db: &impl ConnectionTrait,
    command: Option<Uuid>,
) -> Result<HashMap<Uuid, Vec<RegisteredCommandTarget>>, WarpgateError> {
    let mut query = CommandTarget::Entity::find();
    if let Some(command) = command {
        query = query.filter(CommandTarget::Column::CommandId.eq(command));
    }
    let links = query.all(db).await?;
    let target_ids: HashSet<TargetId> = links.iter().map(|link| link.target_id).collect();
    let names: HashMap<TargetId, String> = Target::Entity::find()
        .filter(Target::Column::Id.is_in(target_ids))
        .all(db)
        .await?
        .into_iter()
        .map(|target| (target.id, target.name))
        .collect();
    let mut targets: HashMap<Uuid, Vec<RegisteredCommandTarget>> = HashMap::new();
    for link in links {
        if let Some(name) = names.get(&link.target_id) {
            targets
                .entry(link.command_id)
                .or_default()
                .push(RegisteredCommandTarget {
                    id: link.target_id,
                    name: name.clone(),
                });
        }
    }
    for list in targets.values_mut() {
        list.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    }
    Ok(targets)
}

/// The roles of each command that has any, sorted by name: two queries
/// however many commands there are. `command` limits it to one command.
async fn command_roles(
    db: &impl sea_orm::ConnectionTrait,
    command: Option<Uuid>,
) -> Result<HashMap<Uuid, Vec<RegisteredCommandRole>>, WarpgateError> {
    let mut query = RoleCommand::Entity::find();
    if let Some(command) = command {
        query = query.filter(RoleCommand::Column::CommandId.eq(command));
    }
    let links = query.all(db).await?;
    let role_ids: HashSet<RoleId> = links.iter().map(|link| link.role_id).collect();
    let names: HashMap<RoleId, String> = Role::Entity::find()
        .filter(Role::Column::Id.is_in(role_ids))
        .all(db)
        .await?
        .into_iter()
        .map(|role| (role.id, role.name))
        .collect();
    let mut roles: HashMap<Uuid, Vec<RegisteredCommandRole>> = HashMap::new();
    for link in links {
        if let Some(name) = names.get(&link.role_id) {
            roles
                .entry(link.command_id)
                .or_default()
                .push(RegisteredCommandRole {
                    id: link.role_id,
                    name: name.clone(),
                });
        }
    }
    for list in roles.values_mut() {
        list.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    }
    Ok(roles)
}

/// One command with its roles and targets
async fn command_view(
    db: &impl sea_orm::ConnectionTrait,
    row: RegisteredCommand::Model,
) -> Result<RegisteredCommandView, WarpgateError> {
    let roles = command_roles(db, Some(row.id))
        .await?
        .remove(&row.id)
        .unwrap_or_default();
    let targets = command_targets(db, Some(row.id))
        .await?
        .remove(&row.id)
        .unwrap_or_default();
    Ok(RegisteredCommandView::new(row, roles, targets))
}

#[derive(Object)]
pub(super) struct RegisteredCommandData {
    pub(super) name: String,
    #[oai(default)]
    pub(super) description: String,
    pub(super) program: String,
    #[oai(default)]
    pub(super) args: String,
    #[oai(default)]
    pub(super) params: String,
    /// Runs on every target of its roles. Left out: on for a new command,
    /// unchanged for an update
    pub(super) all_targets: Option<bool>,
    /// The targets it is limited to without `all_targets` (a non-empty list
    /// with it is refused). Left out: none for a new command, unchanged for
    /// an update
    pub(super) target_ids: Option<Vec<TargetId>>,
}

impl RegisteredCommandData {
    /// The reason the definition is refused, for the administrator
    pub(super) fn check(&self) -> Result<(), String> {
        if self.description.len() > MAX_DESCRIPTION_LEN {
            return Err(format!(
                "description: at most {MAX_DESCRIPTION_LEN} characters"
            ));
        }
        if self.args.len() > MAX_DEFINITION_LEN || self.params.len() > MAX_DEFINITION_LEN {
            return Err(format!(
                "args and params: at most {MAX_DEFINITION_LEN} characters each"
            ));
        }
        if self
            .target_ids
            .as_ref()
            .is_some_and(|ids| ids.len() > MAX_COMMAND_TARGETS)
        {
            return Err(format!("targets: at most {MAX_COMMAND_TARGETS}"));
        }
        Command::parse(&self.name, &self.program, &self.args, &self.params)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<RegisteredCommandView>>),
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<RegisteredCommandView>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum SaveResponse {
    #[oai(status = 200)]
    Ok(Json<RegisteredCommandView>),
    /// The definition is refused; the body says why
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    /// Another command has this name
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

#[derive(Object)]
struct RoleCommandsView {
    /// Any command may run on the role's targets
    any_command: bool,
    /// Secrets in the output of the role's sessions are not masked
    secrets_unmasked: bool,
    /// Registered commands assigned to the role (they matter only without
    /// `any_command`)
    command_ids: Vec<Uuid>,
}

#[derive(ApiResponse)]
enum RoleCommandsResponse {
    #[oai(status = 200)]
    Ok(Json<RoleCommandsView>),
    /// A command id does not exist, or there are too many
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

fn name_taken(error: sea_orm::DbErr) -> Result<SaveResponse, WarpgateError> {
    if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) {
        Ok(SaveResponse::Conflict(Json(
            "a command with this name exists".into(),
        )))
    } else {
        Err(error.into())
    }
}

async fn role_commands_view(
    db: &impl sea_orm::ConnectionTrait,
    role: &Role::Model,
) -> Result<RoleCommandsView, WarpgateError> {
    let mut command_ids: Vec<Uuid> = RoleCommand::Entity::find()
        .filter(RoleCommand::Column::RoleId.eq(role.id))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.command_id)
        .collect();
    command_ids.sort();
    Ok(RoleCommandsView {
        any_command: role.any_command,
        secrets_unmasked: role.secrets_unmasked,
        command_ids,
    })
}

/// What a command runs on after a save
pub(super) struct TargetLimit {
    pub(super) all_targets: bool,
    /// Sorted by name; empty with `all_targets`
    pub(super) targets: Vec<Target::Model>,
}

/// The limit of a command as stored
pub(super) async fn stored_limit(
    db: &impl ConnectionTrait,
    row: &RegisteredCommand::Model,
) -> Result<TargetLimit, WarpgateError> {
    if row.all_targets {
        return Ok(TargetLimit {
            all_targets: true,
            targets: vec![],
        });
    }
    let ids: Vec<TargetId> = CommandTarget::Entity::find()
        .filter(CommandTarget::Column::CommandId.eq(row.id))
        .all(db)
        .await?
        .into_iter()
        .map(|link| link.target_id)
        .collect();
    Ok(TargetLimit {
        all_targets: false,
        targets: Target::Entity::find()
            .filter(Target::Column::Id.is_in(ids))
            .order_by_asc(Target::Column::Name)
            .all(db)
            .await?,
    })
}

/// Whether a saved command runs on all targets: as the body says, else as
/// stored, else (a new command) yes. Targets sent with a result of all
/// targets are refused rather than dropped, so a limit cannot be lost
fn resolved_all_targets(
    given: Option<bool>,
    stored: Option<bool>,
    target_ids: Option<&[TargetId]>,
) -> Result<bool, &'static str> {
    let all_targets = given.or(stored).unwrap_or(true);
    if all_targets && target_ids.is_some_and(|ids| !ids.is_empty()) {
        return Err("target_ids needs all_targets: false");
    }
    Ok(all_targets)
}

/// The reason a role's command list is refused, checked before anything is
/// read: more than [`MAX_ROLE_COMMANDS`] distinct commands
fn check_role_command_count(distinct: usize) -> Result<(), String> {
    if distinct > MAX_ROLE_COMMANDS {
        return Err(format!("at most {MAX_ROLE_COMMANDS} commands"));
    }
    Ok(())
}

/// Whether every target a save names is an SSH target: registered
/// commands run only there, so another kind could never be used
fn only_ssh_targets(
    kinds: impl IntoIterator<Item = Target::TargetKind>,
) -> Result<(), &'static str> {
    if kinds
        .into_iter()
        .any(|kind| kind != Target::TargetKind::Ssh)
    {
        return Err("a target is not an SSH target");
    }
    Ok(())
}

/// The limit a save asks for, from the body and, for fields it leaves out,
/// the command as stored (`None` for a new one). `Err` when a target does not
/// exist
async fn wanted_limit(
    db: &impl ConnectionTrait,
    body: &RegisteredCommandData,
    stored: Option<&RegisteredCommand::Model>,
) -> Result<Result<TargetLimit, String>, WarpgateError> {
    let all_targets = match resolved_all_targets(
        body.all_targets,
        stored.map(|row| row.all_targets),
        body.target_ids.as_deref(),
    ) {
        Ok(all_targets) => all_targets,
        Err(message) => return Ok(Err(message.into())),
    };
    if all_targets {
        return Ok(Ok(TargetLimit {
            all_targets,
            targets: vec![],
        }));
    }
    let (ids, given): (HashSet<TargetId>, bool) = match (&body.target_ids, stored) {
        (Some(ids), _) => (ids.iter().copied().collect(), true),
        (None, Some(row)) => (
            CommandTarget::Entity::find()
                .filter(CommandTarget::Column::CommandId.eq(row.id))
                .all(db)
                .await?
                .into_iter()
                .map(|link| link.target_id)
                .collect(),
            false,
        ),
        (None, None) => (HashSet::new(), false),
    };
    let targets = Target::Entity::find()
        .filter(Target::Column::Id.is_in(ids.iter().copied()))
        .order_by_asc(Target::Column::Name)
        .all(db)
        .await?;
    // A stored row whose target is gone is dropped: the list only shrinks
    if given && targets.len() != ids.len() {
        return Ok(Err("a target does not exist".into()));
    }
    // Rows already stored are kept as they are
    if given && let Err(message) = only_ssh_targets(targets.iter().map(|target| target.kind)) {
        return Ok(Err(message.into()));
    }
    Ok(Ok(TargetLimit {
        all_targets,
        targets,
    }))
}

/// Replaces the command's target rows with `limit`'s
async fn save_limit(
    db: &impl ConnectionTrait,
    command: Uuid,
    limit: &TargetLimit,
) -> Result<(), WarpgateError> {
    CommandTarget::Entity::delete_many()
        .filter(CommandTarget::Column::CommandId.eq(command))
        .exec(db)
        .await?;
    for target in &limit.targets {
        CommandTarget::ActiveModel {
            command_id: Set(command),
            target_id: Set(target.id),
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

fn limit_view(limit: &TargetLimit) -> Vec<RegisteredCommandTarget> {
    limit
        .targets
        .iter()
        .map(|target| RegisteredCommandTarget {
            id: target.id,
            name: target.name.clone(),
        })
        .collect()
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/commands",
        method = "get",
        operation_id = "get_registered_commands"
    )]
    async fn api_list(&self, admin: AdminContext) -> Result<ListResponse, WarpgateError> {
        let db = &admin.services().db;
        let rows = RegisteredCommand::Entity::find()
            .order_by_asc(RegisteredCommand::Column::Name)
            .all(db)
            .await?;
        let mut roles = command_roles(db, None).await?;
        let mut targets = command_targets(db, None).await?;
        Ok(ListResponse::Ok(Json(
            rows.into_iter()
                .map(|row| {
                    let command_roles = roles.remove(&row.id).unwrap_or_default();
                    let command_targets = targets.remove(&row.id).unwrap_or_default();
                    RegisteredCommandView::new(row, command_roles, command_targets)
                })
                .collect(),
        )))
    }

    #[oai(
        path = "/command/:id",
        method = "get",
        operation_id = "get_registered_command"
    )]
    async fn api_get(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<GetResponse, WarpgateError> {
        let db = &admin.services().db;
        let Some(row) = RegisteredCommand::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetResponse::NotFound);
        };
        Ok(GetResponse::Ok(Json(command_view(db, row).await?)))
    }

    #[oai(
        path = "/commands",
        method = "post",
        operation_id = "create_registered_command"
    )]
    async fn api_create(
        &self,
        admin: AdminContext,
        body: Json<RegisteredCommandData>,
    ) -> Result<SaveResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        if let Err(message) = body.check() {
            return Ok(SaveResponse::BadRequest(Json(message)));
        }
        let txn = begin_write(&admin.services().db).await?;
        let limit = match wanted_limit(&txn, &body, None).await? {
            Ok(limit) => limit,
            Err(message) => return Ok(SaveResponse::BadRequest(Json(message))),
        };
        let row = RegisteredCommand::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            description: Set(body.description.clone()),
            program: Set(body.program.clone()),
            args: Set(body.args.clone()),
            params: Set(body.params.clone()),
            all_targets: Set(limit.all_targets),
        };
        let row = match row.insert(&txn).await {
            Ok(row) => row,
            Err(error) => return name_taken(error),
        };
        save_limit(&txn, row.id, &limit).await?;
        txn.commit().await?;
        audit_command(&admin, "created", &row, &limit);
        Ok(SaveResponse::Ok(Json(RegisteredCommandView::new(
            row,
            vec![],
            limit_view(&limit),
        ))))
    }

    #[oai(
        path = "/command/:id",
        method = "put",
        operation_id = "update_registered_command"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        body: Json<RegisteredCommandData>,
    ) -> Result<SaveResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        if let Err(message) = body.check() {
            return Ok(SaveResponse::BadRequest(Json(message)));
        }
        let db = &admin.services().db;
        let txn = begin_write(db).await?;
        let Some(before) = RegisteredCommand::Entity::find_by_id(id.0)
            .one(&txn)
            .await?
        else {
            return Ok(SaveResponse::NotFound);
        };
        let limit = match wanted_limit(&txn, &body, Some(&before)).await? {
            Ok(limit) => limit,
            Err(message) => return Ok(SaveResponse::BadRequest(Json(message))),
        };
        let mut row: RegisteredCommand::ActiveModel = before.into();
        row.name = Set(body.name.clone());
        row.description = Set(body.description.clone());
        row.program = Set(body.program.clone());
        row.args = Set(body.args.clone());
        row.params = Set(body.params.clone());
        row.all_targets = Set(limit.all_targets);
        let row = match row.update(&txn).await {
            Ok(row) => row,
            Err(error) => return name_taken(error),
        };
        save_limit(&txn, row.id, &limit).await?;
        let view = command_view(&txn, row.clone()).await?;
        txn.commit().await?;
        audit_command(&admin, "updated", &row, &limit);
        Ok(SaveResponse::Ok(Json(view)))
    }

    #[oai(
        path = "/command/:id",
        method = "delete",
        operation_id = "delete_registered_command"
    )]
    async fn api_delete(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        let db = &admin.services().db;
        let txn = begin_write(db).await?;
        let Some(row) = RegisteredCommand::Entity::find_by_id(id.0)
            .one(&txn)
            .await?
        else {
            return Ok(DeleteResponse::NotFound);
        };
        // The foreign key cascades too; deleting here keeps SQLite without
        // enforced foreign keys consistent
        RoleCommand::Entity::delete_many()
            .filter(RoleCommand::Column::CommandId.eq(row.id))
            .exec(&txn)
            .await?;
        // The limit as it was, for the record
        let limit = stored_limit(&txn, &row).await?;
        CommandTarget::Entity::delete_many()
            .filter(CommandTarget::Column::CommandId.eq(row.id))
            .exec(&txn)
            .await?;
        RegisteredCommand::Entity::delete_by_id(row.id)
            .exec(&txn)
            .await?;
        txn.commit().await?;
        audit_command(&admin, "deleted", &row, &limit);
        Ok(DeleteResponse::Deleted)
    }

    #[oai(
        path = "/role/:id/commands",
        method = "get",
        operation_id = "get_role_commands"
    )]
    async fn api_get_role_commands(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<RoleCommandsResponse, WarpgateError> {
        let db = &admin.services().db;
        let Some(role) = Role::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(RoleCommandsResponse::NotFound);
        };
        Ok(RoleCommandsResponse::Ok(Json(
            role_commands_view(db, &role).await?,
        )))
    }

    #[oai(
        path = "/role/:id/commands",
        method = "put",
        operation_id = "update_role_commands"
    )]
    async fn api_update_role_commands(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
        body: Json<RoleCommandsView>,
    ) -> Result<RoleCommandsResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        let wanted: HashSet<Uuid> = body.command_ids.iter().copied().collect();
        if let Err(message) = check_role_command_count(wanted.len()) {
            return Ok(RoleCommandsResponse::BadRequest(Json(message)));
        }
        let db = &admin.services().db;
        let txn = begin_write(db).await?;
        let Some(role) = Role::Entity::find_by_id(id.0).one(&txn).await? else {
            return Ok(RoleCommandsResponse::NotFound);
        };
        let commands = RegisteredCommand::Entity::find()
            .filter(RegisteredCommand::Column::Id.is_in(wanted.iter().copied()))
            .order_by_asc(RegisteredCommand::Column::Name)
            .all(&txn)
            .await?;
        if commands.len() != wanted.len() {
            return Ok(RoleCommandsResponse::BadRequest(Json(
                "a command does not exist".into(),
            )));
        }
        RoleCommand::Entity::delete_many()
            .filter(RoleCommand::Column::RoleId.eq(role.id))
            .exec(&txn)
            .await?;
        for command in &commands {
            RoleCommand::ActiveModel {
                role_id: Set(role.id),
                command_id: Set(command.id),
            }
            .insert(&txn)
            .await?;
        }
        let mut model: Role::ActiveModel = role.into();
        model.any_command = Set(body.any_command);
        model.secrets_unmasked = Set(body.secrets_unmasked);
        let role = model.update(&txn).await?;
        let view = role_commands_view(&txn, &role).await?;
        txn.commit().await?;
        AuditEvent::RoleCommandsChanged {
            role_id: role.id,
            role_name: role.name.clone(),
            any_command: role.any_command,
            secrets_unmasked: role.secrets_unmasked,
            commands: commands.into_iter().map(|c| c.name).collect(),
            actor_user_id: admin.auth.user_id(),
        }
        .emit();
        if !role.any_command {
            // Now rather than at the next check
            admin
                .services()
                .close_sessions_without_any_command()
                .await?;
        }
        Ok(RoleCommandsResponse::Ok(Json(view)))
    }
}

pub(super) fn audit_command(
    admin: &AdminContext,
    action: &'static str,
    row: &RegisteredCommand::Model,
    limit: &TargetLimit,
) {
    AuditEvent::RegisteredCommandChanged {
        action,
        command_id: row.id,
        name: row.name.clone(),
        program: row.program.clone(),
        args: row.args.clone(),
        params: row.params.clone(),
        all_targets: limit.all_targets,
        targets: limit
            .targets
            .iter()
            .map(|target| (target.id, target.name.clone()))
            .collect(),
        actor_user_id: admin.auth.user_id(),
    }
    .emit();
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::TargetId;
    use warpgate_db_entities::Target::TargetKind;

    use super::{
        MAX_ROLE_COMMANDS, check_role_command_count, only_ssh_targets, resolved_all_targets,
    };

    #[test]
    fn a_role_has_at_most_a_thousand_commands() {
        assert_eq!(MAX_ROLE_COMMANDS, 1000);
        assert_eq!(check_role_command_count(0), Ok(()));
        assert_eq!(check_role_command_count(1000), Ok(()));
        assert_eq!(
            check_role_command_count(1001),
            Err("at most 1000 commands".into())
        );
    }

    #[test]
    fn only_ssh_targets_may_be_listed() {
        assert_eq!(only_ssh_targets([]), Ok(()));
        assert_eq!(only_ssh_targets([TargetKind::Ssh, TargetKind::Ssh]), Ok(()));
        assert!(only_ssh_targets([TargetKind::Ssh, TargetKind::Http]).is_err());
    }

    #[test]
    fn targets_with_all_targets_are_refused() {
        let one = [TargetId(Uuid::new_v4())];
        // Left out: a new command runs on all targets, an update keeps it
        assert_eq!(resolved_all_targets(None, None, None), Ok(true));
        assert_eq!(resolved_all_targets(None, Some(false), None), Ok(false));
        assert_eq!(resolved_all_targets(None, Some(true), Some(&[])), Ok(true));
        assert_eq!(
            resolved_all_targets(Some(false), Some(true), Some(&one)),
            Ok(false)
        );
        // Targets that would be dropped: sent with all targets, or left
        // to an all-targets default
        for (given, stored) in [(Some(true), Some(false)), (None, Some(true)), (None, None)] {
            assert!(resolved_all_targets(given, stored, Some(&one)).is_err());
        }
    }
}
