//! The web UI language a user chose for themselves (fork addition).
//!
//! At most one row per user. `user_id` is a foreign key with
//! `ON DELETE CASCADE`, so a deleted user takes the row with them.
//!
//! The column holds a plain string so that a value a later build no longer
//! knows reads as "no choice" instead of failing the query.

use poem_openapi::Enum;
use sea_orm::entity::prelude::*;
use serde::Serialize;
use warpgate_common::UserId;

/// The languages of the web UI.
#[derive(Enum, Serialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[oai(rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum UiLanguage {
    En,
    Ja,
}

impl UiLanguage {
    pub const ALL: &'static [Self] = &[Self::En, Self::Ja];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ja => "ja",
        }
    }

    /// `None` for anything that is not exactly one of the codes.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "en" => Some(Self::En),
            "ja" => Some(Self::Ja),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "ui_languages")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: UserId,
    pub language: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::User::Entity",
        from = "Column::UserId",
        to = "super::User::Column::Id",
        on_delete = "Cascade"
    )]
    User,
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_match_the_api() {
        use poem_openapi::types::ToJSON;
        for l in UiLanguage::ALL {
            assert_eq!(UiLanguage::parse(l.as_str()), Some(*l));
            assert_eq!(l.to_json(), Some(serde_json::json!(l.as_str())));
            assert_eq!(serde_json::to_value(l).unwrap(), serde_json::json!(l.as_str()));
        }
        for other in ["", "EN", "Ja", "ja-JP", "fr", " en"] {
            assert_eq!(UiLanguage::parse(other), None, "{other:?}");
        }
    }
}
