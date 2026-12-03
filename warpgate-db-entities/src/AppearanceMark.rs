//! Appearance marks (fork addition): a colour for a user, role or target and
//! an icon for a user or target, shown next to its name in the web UI.
//!
//! One row per marked object. Exactly one of `user_id`, `role_id` and
//! `target_id` is set; each is a foreign key with `ON DELETE CASCADE`, so a
//! deleted object takes its mark with it on every path that deletes it.
//!
//! Colours and icons are names from the fixed lists below. Columns hold plain
//! strings so that a name a later build no longer knows reads as "no mark"
//! instead of failing the whole query.

use poem_openapi::Enum;
use sea_orm::entity::prelude::*;
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId};

/// Declares a closed list of names: an API enum plus its database strings.
macro_rules! named_list {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $value:literal,)* }) => {
        $(#[$meta])*
        #[derive(Enum, Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[oai(rename_all = "kebab-case")]
        pub enum $name {
            $($variant,)*
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value,)*
                }
            }

            /// `None` for anything that is not exactly one of the names.
            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

named_list! {
    /// Colours an administrator can give a user, role or target.
    MarkColor {
        Red = "red",
        Orange = "orange",
        Yellow = "yellow",
        Green = "green",
        Teal = "teal",
        Blue = "blue",
        Indigo = "indigo",
        Purple = "purple",
        Pink = "pink",
        Gray = "gray",
    }
}

named_list! {
    /// Icons an administrator can give a user or target. The names are
    /// Font Awesome (free, solid) icon names.
    MarkIcon {
        User = "user",
        UserTie = "user-tie",
        UserShield = "user-shield",
        UserGear = "user-gear",
        UserSecret = "user-secret",
        Users = "users",
        Robot = "robot",
        Server = "server",
        Database = "database",
        HardDrive = "hard-drive",
        Desktop = "desktop",
        Laptop = "laptop",
        MobileScreen = "mobile-screen",
        Microchip = "microchip",
        NetworkWired = "network-wired",
        Cloud = "cloud",
        Globe = "globe",
        Terminal = "terminal",
        Code = "code",
        Box = "box",
        Cube = "cube",
        Cubes = "cubes",
        Key = "key",
        Lock = "lock",
        ShieldHalved = "shield-halved",
        Fingerprint = "fingerprint",
        House = "house",
        Building = "building",
        Industry = "industry",
        Flask = "flask",
        Star = "star",
        Flag = "flag",
        Bolt = "bolt",
        Fire = "fire",
        Leaf = "leaf",
        Rocket = "rocket",
        Bug = "bug",
        Gear = "gear",
        Wrench = "wrench",
        Toolbox = "toolbox",
        Book = "book",
        Folder = "folder",
        Envelope = "envelope",
        Bell = "bell",
        Moon = "moon",
        Sun = "sun",
        Snowflake = "snowflake",
        Tree = "tree",
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "appearance_marks")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub user_id: Option<UserId>,
    #[sea_orm(unique)]
    pub role_id: Option<RoleId>,
    #[sea_orm(unique)]
    pub target_id: Option<TargetId>,
    pub color: Option<String>,
    pub icon: Option<String>,
}

impl Model {
    pub fn mark_color(&self) -> Option<MarkColor> {
        self.color.as_deref().and_then(MarkColor::parse)
    }

    pub fn mark_icon(&self) -> Option<MarkIcon> {
        self.icon.as_deref().and_then(MarkIcon::parse)
    }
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
    #[sea_orm(
        belongs_to = "super::Role::Entity",
        from = "Column::RoleId",
        to = "super::Role::Column::Id",
        on_delete = "Cascade"
    )]
    Role,
    #[sea_orm(
        belongs_to = "super::Target::Entity",
        from = "Column::TargetId",
        to = "super::Target::Column::Id",
        on_delete = "Cascade"
    )]
    Target,
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn names_round_trip_and_are_unique() {
        let colors: HashSet<_> = MarkColor::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(colors.len(), MarkColor::ALL.len());
        for c in MarkColor::ALL {
            assert_eq!(MarkColor::parse(c.as_str()), Some(*c));
        }
        let icons: HashSet<_> = MarkIcon::ALL.iter().map(|i| i.as_str()).collect();
        assert_eq!(icons.len(), MarkIcon::ALL.len());
        for i in MarkIcon::ALL {
            assert_eq!(MarkIcon::parse(i.as_str()), Some(*i));
        }
    }

    #[test]
    fn api_names_match_database_names() {
        use poem_openapi::types::ToJSON;
        for c in MarkColor::ALL {
            assert_eq!(c.to_json(), Some(serde_json::json!(c.as_str())));
        }
        for i in MarkIcon::ALL {
            assert_eq!(i.to_json(), Some(serde_json::json!(i.as_str())));
        }
    }

    #[test]
    fn only_exact_names_parse() {
        for bad in [
            "", "Red", "red ", " red", "#ff0000", "red;", "url(x)", "blue\"", "server\n",
            "SERVER", "fa-server", "../server",
        ] {
            assert_eq!(MarkColor::parse(bad), None, "{bad:?}");
            assert_eq!(MarkIcon::parse(bad), None, "{bad:?}");
        }
    }
}
