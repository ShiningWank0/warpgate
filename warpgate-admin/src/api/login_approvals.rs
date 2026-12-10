//! Login approvals given in the browser (or from Slack or Discord) that are
//! in force now, and cancelling one: its connection is closed if still open,
//! and an approval for a target or all targets is not reused any more.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use time::OffsetDateTime;
use warpgate_common::auth::ApprovalScope;
use warpgate_common::{AdminPermission, UserSessionId, WarpgateError};
use warpgate_core::approval_cancel::{CancelOutcome, login_approvals_in_force};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::TicketRequest::TicketRequestDeniedVia;

use super::AdminContext;
use super::ticket_requests_detail::{cancel_actor, nothing_cancelled};

pub struct Api;

#[derive(Object)]
struct LoginApprovalItem {
    /// The login's session
    id: UserSessionId,
    target: String,
    started: OffsetDateTime,
    /// Which question this is (with `id` and `target`): pass it back to
    /// cancel, so that a question asked again since is not cancelled
    question: String,
    username: String,
    protocol: String,
    address: Option<String>,
    scope: Option<ApprovalScope>,
    resolved_at: Option<OffsetDateTime>,
    resolved_by_username: Option<String>,
    /// Until when an approval for a target or all targets may be reused
    reusable_until: Option<OffsetDateTime>,
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<LoginApprovalItem>>),
}

#[derive(Object)]
struct CancelLoginApprovalRequest {
    target: String,
    /// The `question` of the listed approval
    question: String,
}

/// A question's `started`, exactly (a browser's dates keep milliseconds
/// only)
fn question_key(started: OffsetDateTime) -> String {
    started.unix_timestamp_nanos().to_string()
}

fn parse_question_key(key: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(key.parse().ok()?).ok()
}

#[derive(ApiResponse)]
enum CancelResponse {
    #[oai(status = 200)]
    Ok,
    #[oai(status = 404)]
    NotFound,
    /// Nothing changed: already cancelled, or nothing left to cancel (its
    /// connection ended and it cannot be reused)
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/login-approvals",
        method = "get",
        operation_id = "get_login_approvals"
    )]
    async fn api_list(&self, admin: AdminContext) -> Result<ListResponse, WarpgateError> {
        admin.require(AdminPermission::ApproveSessions)?;

        let db = &admin.services().db;
        let grace = Parameters::Entity::get(db)
            .await?
            .web_approval_grace_period_seconds
            .filter(|s| *s > 0)
            .map(time::Duration::seconds);
        let rows = login_approvals_in_force(db).await?;
        Ok(ListResponse::Ok(Json(
            rows.into_iter()
                .map(|r| {
                    let reusable = matches!(
                        r.scope,
                        Some(ApprovalScope::Target | ApprovalScope::AllTargets)
                    );
                    LoginApprovalItem {
                        id: r.session_id,
                        reusable_until: match (reusable, r.resolved_at, grace) {
                            (true, Some(at), Some(grace)) => Some(at + grace),
                            _ => None,
                        },
                        target: r.target,
                        question: question_key(r.started),
                        started: r.started,
                        username: r.username,
                        protocol: r.protocol,
                        address: r.remote_address,
                        scope: r.scope,
                        resolved_at: r.resolved_at,
                        resolved_by_username: r.resolved_by_username,
                    }
                })
                .collect(),
        )))
    }

    /// Cancels a login's approval: its connection is closed if still open,
    /// and it is not reused any more
    #[oai(
        path = "/login-approvals/:id/cancel",
        method = "post",
        operation_id = "cancel_login_approval"
    )]
    async fn api_cancel(
        &self,
        admin: AdminContext,
        Path(id): Path<UserSessionId>,
        body: Json<CancelLoginApprovalRequest>,
    ) -> Result<CancelResponse, WarpgateError> {
        admin.require(AdminPermission::ApproveSessions)?;

        let Some(started) = parse_question_key(&body.question) else {
            return Ok(CancelResponse::NotFound);
        };
        let outcome = admin
            .services()
            .cancel_login_approval(
                id,
                &body.target,
                Some(started),
                &cancel_actor(&admin),
                TicketRequestDeniedVia::Admin,
            )
            .await?;
        if let Some(message) = nothing_cancelled(&outcome) {
            return Ok(CancelResponse::Conflict(Json(message)));
        }
        Ok(match outcome {
            CancelOutcome::Cancelled(_) => CancelResponse::Ok,
            _ => CancelResponse::NotFound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_key_is_exact() {
        let started = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_123_456_789).unwrap();
        assert_eq!(parse_question_key(&question_key(started)), Some(started));
        assert_eq!(parse_question_key("x"), None);
    }
}
