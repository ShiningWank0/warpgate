use poem_openapi::Enum;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::agent_policy::{ReportKind, ReportSeverity};
use warpgate_common::{TargetId, UserId, UserSessionId};

/// API form of [`ReportKind`].
#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename = "AgentReportKind", rename_all = "snake_case")]
pub enum Kind {
    PeriodicCheck,
    Vulnerability,
    WorkLog,
}

impl From<Kind> for ReportKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::PeriodicCheck => Self::PeriodicCheck,
            Kind::Vulnerability => Self::Vulnerability,
            Kind::WorkLog => Self::WorkLog,
        }
    }
}

impl From<ReportKind> for Kind {
    fn from(k: ReportKind) -> Self {
        match k {
            ReportKind::PeriodicCheck => Self::PeriodicCheck,
            ReportKind::Vulnerability => Self::Vulnerability,
            ReportKind::WorkLog => Self::WorkLog,
        }
    }
}

/// API form of [`ReportSeverity`].
#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename = "AgentReportSeverity", rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<Severity> for ReportSeverity {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Info => Self::Info,
            Severity::Low => Self::Low,
            Severity::Medium => Self::Medium,
            Severity::High => Self::High,
            Severity::Critical => Self::Critical,
        }
    }
}

impl From<ReportSeverity> for Severity {
    fn from(s: ReportSeverity) -> Self {
        match s {
            ReportSeverity::Info => Self::Info,
            ReportSeverity::Low => Self::Low,
            ReportSeverity::Medium => Self::Medium,
            ReportSeverity::High => Self::High,
            ReportSeverity::Critical => Self::Critical,
        }
    }
}

/// A report an agent filed: a periodic check, a vulnerability investigation
/// or a work log. Warpgate is the record of it; notifications only point here.
///
/// The body is untrusted agent output and is only ever shown as plain text.
/// References are kept as snapshots too, so a report survives the agent,
/// target, request or session it mentions being deleted.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "agent_reports")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Null once the agent is deleted; `agent_username` remains.
    pub agent_id: Option<UserId>,
    pub agent_username: String,
    /// The credential the report was filed with.
    pub credential_id: Option<Uuid>,
    /// `warpgate_common::agent_policy::ReportKind::as_str`
    pub kind: String,
    /// `warpgate_common::agent_policy::ReportSeverity::as_str`
    pub severity: String,
    #[sea_orm(column_type = "Text")]
    pub title: String,
    pub target_id: Option<TargetId>,
    pub target_name: Option<String>,
    pub ticket_request_id: Option<Uuid>,
    pub user_session_id: Option<UserSessionId>,
    #[sea_orm(column_type = "Text")]
    pub body: String,
    pub created: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Agent,
    Target,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Agent => Entity::belongs_to(super::User::Entity)
                .from(Column::AgentId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::SetNull)
                .into(),
            Self::Target => Entity::belongs_to(super::Target::Entity)
                .from(Column::TargetId)
                .to(super::Target::Column::Id)
                .on_delete(ForeignKeyAction::SetNull)
                .into(),
        }
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    /// `None` only if the row was written with a name this build does not know.
    pub fn report_kind(&self) -> Option<Kind> {
        ReportKind::parse(&self.kind).map(Into::into)
    }

    pub fn report_severity(&self) -> Option<Severity> {
        ReportSeverity::parse(&self.severity).map(Into::into)
    }
}
