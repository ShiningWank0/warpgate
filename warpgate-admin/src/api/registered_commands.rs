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
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set, SqlErr};
use uuid::Uuid;
use warpgate_common::{AdminPermission, RoleId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{RegisteredCommand, Role, RoleCommand, begin_write};
use warpgate_named_ops::Command;

use super::AdminContext;

/// Longest description accepted
const MAX_DESCRIPTION_LEN: usize = 1000;
/// Longest `args` or `params` text accepted
const MAX_DEFINITION_LEN: usize = 8192;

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
}

#[derive(Object, Clone)]
struct RegisteredCommandRole {
    id: RoleId,
    name: String,
}

impl RegisteredCommandView {
    fn new(row: RegisteredCommand::Model, roles: Vec<RegisteredCommandRole>) -> Self {
        Self {
            id: row.id,
            name: row.name,
            description: row.description,
            program: row.program,
            args: row.args,
            params: row.params,
            roles,
        }
    }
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

/// One command with its roles
async fn command_view(
    db: &impl sea_orm::ConnectionTrait,
    row: RegisteredCommand::Model,
) -> Result<RegisteredCommandView, WarpgateError> {
    let roles = command_roles(db, Some(row.id))
        .await?
        .remove(&row.id)
        .unwrap_or_default();
    Ok(RegisteredCommandView::new(row, roles))
}

#[derive(Object)]
struct RegisteredCommandData {
    name: String,
    #[oai(default)]
    description: String,
    program: String,
    #[oai(default)]
    args: String,
    #[oai(default)]
    params: String,
}

impl RegisteredCommandData {
    /// The reason the definition is refused, for the administrator
    fn check(&self) -> Result<(), String> {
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
    /// A command id does not exist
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
        Ok(ListResponse::Ok(Json(
            rows.into_iter()
                .map(|row| {
                    let command_roles = roles.remove(&row.id).unwrap_or_default();
                    RegisteredCommandView::new(row, command_roles)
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
        let row = RegisteredCommand::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            description: Set(body.description.clone()),
            program: Set(body.program.clone()),
            args: Set(body.args.clone()),
            params: Set(body.params.clone()),
        };
        let row = match row.insert(&admin.services().db).await {
            Ok(row) => row,
            Err(error) => return name_taken(error),
        };
        audit_command(&admin, "created", &row);
        Ok(SaveResponse::Ok(Json(RegisteredCommandView::new(
            row,
            vec![],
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
        let Some(before) = RegisteredCommand::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(SaveResponse::NotFound);
        };
        let mut row: RegisteredCommand::ActiveModel = before.into();
        row.name = Set(body.name.clone());
        row.description = Set(body.description.clone());
        row.program = Set(body.program.clone());
        row.args = Set(body.args.clone());
        row.params = Set(body.params.clone());
        let row = match row.update(db).await {
            Ok(row) => row,
            Err(error) => return name_taken(error),
        };
        audit_command(&admin, "updated", &row);
        Ok(SaveResponse::Ok(Json(command_view(db, row).await?)))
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
        RegisteredCommand::Entity::delete_by_id(row.id)
            .exec(&txn)
            .await?;
        txn.commit().await?;
        audit_command(&admin, "deleted", &row);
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
        let db = &admin.services().db;
        let txn = begin_write(db).await?;
        let Some(role) = Role::Entity::find_by_id(id.0).one(&txn).await? else {
            return Ok(RoleCommandsResponse::NotFound);
        };
        let wanted: HashSet<Uuid> = body.command_ids.iter().copied().collect();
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
        Ok(RoleCommandsResponse::Ok(Json(view)))
    }
}

fn audit_command(admin: &AdminContext, action: &'static str, row: &RegisteredCommand::Model) {
    AuditEvent::RegisteredCommandChanged {
        action,
        command_id: row.id,
        name: row.name.clone(),
        program: row.program.clone(),
        args: row.args.clone(),
        params: row.params.clone(),
        actor_user_id: admin.auth.user_id(),
    }
    .emit();
}
