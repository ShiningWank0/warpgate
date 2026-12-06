use poem_openapi::Enum;
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// The kind of a recording key. Only post-quantum kinds exist; more can be
/// added here. Each kind has its own strict parser
/// (`warpgate_core::recordings::encryption`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, EnumIter, Enum, DeriveActiveEnum, Serialize, Deserialize,
)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(64))")]
pub enum RecordingKeyKind {
    /// An age recipient `age1pq1…`: ML-KEM-768 with X25519 (hybrid)
    #[sea_orm(string_value = "age-pq-mlkem768-x25519")]
    #[oai(rename = "age-pq-mlkem768-x25519")]
    #[serde(rename = "age-pq-mlkem768-x25519")]
    AgePqMlkem768X25519,
}

/// A public key that new session recordings are encrypted to. The gateway
/// never holds the matching private key.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "recording_keys")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: RecordingKeyKind,
    /// The key in its canonical text form
    #[sea_orm(column_type = "Text")]
    pub public_key: String,
    /// Lowercase hex SHA-256 of `public_key`
    #[sea_orm(unique)]
    pub fingerprint: String,
    pub label: String,
    pub created: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
