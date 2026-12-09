//! Reports filed by agent accounts. Warpgate holds the record; anything sent
//! elsewhere (chat notifications) carries only the title, severity and a link
//! back here, never the body, which may contain whatever the agent saw.

use std::time::Duration;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QuerySelect, Set,
};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::agent_policy::{
    ReportKind, ReportRejection, ReportSeverity, check_report, measure_report,
};
use warpgate_common::{TargetId, UserId, UserSessionId, WarpgateError};
use warpgate_db_entities::{AgentReport, TicketRequest, UserSession, begin_write};

use crate::logging::AuditEvent;

/// The agent filing a report, as authenticated.
#[derive(Clone, Debug)]
pub struct ReportingAgent {
    pub id: UserId,
    pub username: String,
    pub credential_id: Uuid,
}

#[derive(Clone, Debug)]
pub struct NewAgentReport {
    pub kind: ReportKind,
    pub severity: ReportSeverity,
    pub title: String,
    pub body: String,
    /// Already checked to be a target this agent's roles grant.
    pub target: Option<(TargetId, String)>,
    pub ticket_request_id: Option<Uuid>,
    pub user_session_id: Option<UserSessionId>,
}

#[derive(Debug, thiserror::Error)]
pub enum SubmitReportError {
    #[error("invalid report: {0:?}")]
    Invalid(ReportRejection),
    /// Not one of this agent's requests (or no such request).
    #[error("ticket request not found")]
    RequestNotFound,
    /// Not one of this agent's sessions (or no such session).
    #[error("session not found")]
    SessionNotFound,
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for SubmitReportError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

/// Stores a report. The per-agent limit is checked in the same write
/// transaction as the insert, after locking the agent's row.
pub async fn submit_report(
    db: &DatabaseConnection,
    agent: &ReportingAgent,
    report: NewAgentReport,
    max_per_agent: u64,
) -> Result<AgentReport::Model, SubmitReportError> {
    // Checked before touching the database, so an oversized body costs nothing.
    check_report(measure_report(&report.title, &report.body, 0, 1))
        .map_err(SubmitReportError::Invalid)?;

    if let Some(id) = report.ticket_request_id {
        let owned = TicketRequest::Entity::find_by_id(id)
            .filter(TicketRequest::Column::UserId.eq(agent.id))
            .count(db)
            .await?;
        if owned == 0 {
            return Err(SubmitReportError::RequestNotFound);
        }
    }
    if let Some(id) = report.user_session_id {
        let owned = UserSession::Entity::find_by_id(id)
            .filter(UserSession::Column::UserId.eq(agent.id))
            .count(db)
            .await?;
        if owned == 0 {
            return Err(SubmitReportError::SessionNotFound);
        }
    }

    // Serialised per agent: its row is locked first (FOR UPDATE on
    // PostgreSQL and MySQL; SQLite's write transaction already excludes other
    // writers), so concurrent submissions cannot both see room below the cap.
    let txn = begin_write(db).await?;
    warpgate_db_entities::User::Entity::find_by_id(agent.id)
        .lock_exclusive()
        .one(&txn)
        .await?;
    let stored = AgentReport::Entity::find()
        .filter(AgentReport::Column::AgentId.eq(agent.id))
        .count(&txn)
        .await?;
    check_report(measure_report(
        &report.title,
        &report.body,
        stored,
        max_per_agent,
    ))
    .map_err(SubmitReportError::Invalid)?;

    let (target_id, target_name) = report.target.unzip();
    let model = AgentReport::ActiveModel {
        id: Set(Uuid::new_v4()),
        agent_id: Set(Some(agent.id)),
        agent_username: Set(agent.username.clone()),
        credential_id: Set(Some(agent.credential_id)),
        kind: Set(report.kind.as_str().into()),
        severity: Set(report.severity.as_str().into()),
        title: Set(report.title.trim().to_string()),
        target_id: Set(target_id),
        target_name: Set(target_name),
        ticket_request_id: Set(report.ticket_request_id),
        user_session_id: Set(report.user_session_id),
        body: Set(report.body),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;

    AuditEvent::AgentReportSubmitted {
        report_id: model.id,
        kind: model.kind.clone(),
        severity: model.severity.clone(),
        user_id: agent.id,
        username: agent.username.clone(),
        credential_id: agent.credential_id,
        target_name: model.target_name.clone(),
        body_bytes: model.body.len(),
    }
    .emit();
    Ok(model)
}

/// The time before which reports are deleted, or `None` when `retention`
/// reaches back further than time can be represented (nothing is that old).
/// Never panics: the caller runs inside the gateway's cleanup loop, and a
/// panic there would stop log and recording cleanup too.
pub fn retention_cutoff(now: OffsetDateTime, retention: Duration) -> Option<OffsetDateTime> {
    time::Duration::try_from(retention)
        .ok()
        .and_then(|retention| now.checked_sub(retention))
}

/// Deletes reports older than `retention`. Returns how many went.
pub async fn purge_expired_reports(
    db: &DatabaseConnection,
    retention: Duration,
) -> Result<u64, WarpgateError> {
    let Some(cutoff) = retention_cutoff(OffsetDateTime::now_utc(), retention) else {
        // A retention reaching before the earliest representable time keeps everything
        return Ok(0);
    };
    let deleted = AgentReport::Entity::delete_many()
        .filter(AgentReport::Column::Created.lt(cutoff))
        .exec(db)
        .await?
        .rows_affected;
    if deleted > 0 {
        AuditEvent::AgentReportsPurged {
            count: deleted,
            older_than: cutoff,
        }
        .emit();
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use time::OffsetDateTime;

    use super::retention_cutoff;

    #[test]
    fn an_unrepresentable_retention_deletes_nothing_and_never_panics() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            retention_cutoff(now, Duration::from_secs(86_400)),
            Some(now - time::Duration::days(1))
        );
        assert_eq!(retention_cutoff(now, Duration::ZERO), Some(now));
        for huge in [
            Duration::from_secs(u64::MAX),
            Duration::MAX,
            Duration::from_secs(400_000 * 365 * 86_400),
        ] {
            assert_eq!(retention_cutoff(now, huge), None, "{huge:?}");
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod db_tests {
    use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::agent_policy::MAX_REPORT_BODY_BYTES;
    use warpgate_common::{UserId, UserSessionId};
    use warpgate_db_entities::{AgentReport, User, UserSession};

    use super::*;
    use crate::resources::tests::db;

    async fn agent(db: &DatabaseConnection, username: &str) -> ReportingAgent {
        let id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(id),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
            is_agent: Set(true),
            disabled: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        ReportingAgent {
            id,
            username: username.into(),
            credential_id: Uuid::new_v4(),
        }
    }

    fn report(title: &str, body: &str) -> NewAgentReport {
        NewAgentReport {
            kind: ReportKind::WorkLog,
            severity: ReportSeverity::Info,
            title: title.into(),
            body: body.into(),
            target: None,
            ticket_request_id: None,
            user_session_id: None,
        }
    }

    async fn session_of(db: &DatabaseConnection, user_id: UserId) -> UserSessionId {
        let id = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(id),
            username: Set(None),
            user_id: Set(Some(user_id)),
            remote_address: Set(String::new()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("SSH".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn concurrent_reports_stop_at_the_cap() {
        let db = db().await;
        let a = agent(&db, "agent-a").await;
        let results = futures::future::join_all(
            (0..6).map(|i| submit_report(&db, &a, report(&format!("r{i}"), ""), 3)),
        )
        .await;
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 3);
        assert_eq!(AgentReport::Entity::find().all(&db).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn reports_are_bounded_and_counted_per_agent() {
        let db = db().await;
        let a = agent(&db, "agent-a").await;
        let b = agent(&db, "agent-b").await;

        let stored = submit_report(&db, &a, report("  disk check ", "ok\n"), 2)
            .await
            .unwrap();
        assert_eq!(stored.title, "disk check");
        assert_eq!(stored.agent_id, Some(a.id));
        assert_eq!(stored.credential_id, Some(a.credential_id));
        submit_report(&db, &a, report("second", ""), 2)
            .await
            .unwrap();
        assert!(matches!(
            submit_report(&db, &a, report("third", ""), 2).await,
            Err(SubmitReportError::Invalid(ReportRejection::AtCapacity))
        ));
        // Another agent's limit is its own.
        submit_report(&db, &b, report("first", ""), 2)
            .await
            .unwrap();

        assert!(matches!(
            submit_report(
                &db,
                &b,
                report("t", &"x".repeat(MAX_REPORT_BODY_BYTES + 1)),
                9
            )
            .await,
            Err(SubmitReportError::Invalid(ReportRejection::BodyTooLarge))
        ));
        assert!(matches!(
            submit_report(&db, &b, report("a\nb", ""), 9).await,
            Err(SubmitReportError::Invalid(ReportRejection::TitleNotOneLine))
        ));
        assert_eq!(AgentReport::Entity::find().all(&db).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn references_must_belong_to_the_agent() {
        let db = db().await;
        let a = agent(&db, "agent-a").await;
        let b = agent(&db, "agent-b").await;
        let b_session = session_of(&db, b.id).await;
        let a_session = session_of(&db, a.id).await;

        let mut r = report("t", "");
        r.user_session_id = Some(b_session);
        assert!(matches!(
            submit_report(&db, &a, r.clone(), 9).await,
            Err(SubmitReportError::SessionNotFound)
        ));
        r.user_session_id = Some(a_session);
        submit_report(&db, &a, r, 9).await.unwrap();

        let mut r = report("t", "");
        r.ticket_request_id = Some(Uuid::new_v4());
        assert!(matches!(
            submit_report(&db, &a, r, 9).await,
            Err(SubmitReportError::RequestNotFound)
        ));
    }

    #[tokio::test]
    async fn a_report_outlives_its_agent_and_ages_out() {
        let db = db().await;
        let a = agent(&db, "agent-a").await;
        let kept = submit_report(&db, &a, report("t", "b"), 9).await.unwrap();
        User::Entity::delete_by_id(a.id).exec(&db).await.unwrap();
        let kept = AgentReport::Entity::find_by_id(kept.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.agent_id, None);
        assert_eq!(kept.agent_username, "agent-a");

        let mut old: AgentReport::ActiveModel = kept.into();
        old.created = Set(OffsetDateTime::now_utc() - time::Duration::days(10));
        old.update(&db).await.unwrap();
        assert_eq!(
            purge_expired_reports(&db, Duration::from_secs(11 * 86_400))
                .await
                .unwrap(),
            0
        );
        // A retention past the representable range keeps everything
        assert_eq!(
            purge_expired_reports(&db, Duration::from_secs(u64::MAX))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            purge_expired_reports(&db, Duration::from_secs(9 * 86_400))
                .await
                .unwrap(),
            1
        );
    }
}
