//! Background tasks that stop instead of being started again on their own
//! (see `warpgate_core::background_tasks`): which of them are stopped on the
//! node that answers, and starting one again after looking at the cause.
//!
//! Both take the instance settings permission (`ConfigEdit`), like the
//! settings of the integrations they belong to.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use time::OffsetDateTime;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_core::background_tasks::{self, StartError, Stopped};
use warpgate_core::logging::{self, AuditEvent, NotStored};

use super::AdminContext;

pub struct Api;

/// Why a background task is stopped. The full message and the call path
/// are in the log entry `BackgroundTaskStopped1`.
#[derive(Object)]
pub struct BackgroundTaskStop {
    pub at: OffsetDateTime,
    /// `file:line` of the panic
    pub location: Option<String>,
    /// The start of the message, on one line: the integration's tokens
    /// replaced and registered secret values masked
    pub message: String,
}

impl From<Stopped> for BackgroundTaskStop {
    fn from(stopped: Stopped) -> Self {
        Self {
            at: stopped.at,
            location: stopped.location,
            message: stopped.message,
        }
    }
}

/// Log entries that did not fit in the queue to the database since the
/// last `LogEntriesNotStored1` entry. The other log outputs got them.
#[derive(Object)]
pub struct NotStoredLogEntries {
    pub count: u64,
    pub first: OffsetDateTime,
    pub last: OffsetDateTime,
}

impl From<NotStored> for NotStoredLogEntries {
    fn from(not_stored: NotStored) -> Self {
        Self {
            count: not_stored.count,
            first: not_stored.first,
            last: not_stored.last,
        }
    }
}

#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename_all = "snake_case")]
enum BackgroundTaskState {
    Running,
    Stopped,
}

#[derive(Object)]
struct BackgroundTask {
    /// Such as `cleanup`, `slack` or `heartbeat` (see
    /// `warpgate_core::background_tasks`)
    name: String,
    // Not a doc comment: one would wrap the enum's $ref in allOf
    state: BackgroundTaskState,
    stopped: Option<BackgroundTaskStop>,
    // Only for `log_writer`, while entries were not stored. Not a doc
    // comment: one would wrap the $ref in allOf
    not_stored: Option<NotStoredLogEntries>,
}

fn task(name: &'static str, stopped: Option<Stopped>) -> BackgroundTask {
    BackgroundTask {
        name: name.to_string(),
        state: if stopped.is_some() {
            BackgroundTaskState::Stopped
        } else {
            BackgroundTaskState::Running
        },
        stopped: stopped.map(Into::into),
        not_stored: (name == background_tasks::LOG_WRITER)
            .then(logging::not_stored)
            .flatten()
            .map(Into::into),
    }
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<BackgroundTask>>),
}

#[derive(ApiResponse)]
enum StartResponse {
    #[oai(status = 200)]
    Ok(Json<BackgroundTask>),
    #[oai(status = 404)]
    NotFound,
    /// The task is not stopped
    #[oai(status = 409)]
    Conflict,
}

// The handlers are async for poem-openapi; these two have nothing to await
#[allow(clippy::unused_async)]
#[OpenApi]
impl Api {
    #[oai(
        path = "/background-tasks",
        method = "get",
        operation_id = "get_background_tasks"
    )]
    async fn api_get(&self, admin: AdminContext) -> Result<GetResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        Ok(GetResponse::Ok(Json(
            background_tasks::list()
                .into_iter()
                .map(|(name, stopped)| task(name, stopped))
                .collect(),
        )))
    }

    #[oai(
        path = "/background-tasks/:name/start",
        method = "post",
        operation_id = "start_background_task"
    )]
    async fn api_start(
        &self,
        admin: AdminContext,
        name: Path<String>,
    ) -> Result<StartResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        match background_tasks::start(&name.0) {
            Err(StartError::Unknown) => Ok(StartResponse::NotFound),
            Err(StartError::NotStopped) => Ok(StartResponse::Conflict),
            Ok(name) => {
                AuditEvent::BackgroundTaskStarted {
                    task: name,
                    actor_user_id: admin.auth.user_id(),
                }
                .emit();
                // The integrations read their settings again at once
                warpgate_core::chat_settings::changed().notify_waiters();
                Ok(StartResponse::Ok(Json(task(
                    name,
                    background_tasks::stopped(name),
                ))))
            }
        }
    }
}
