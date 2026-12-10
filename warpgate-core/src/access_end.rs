//! When a user's access to one target ends, and whether access that was lost
//! ended by reaching its recorded end. The SSH server tells the client both.
//!
//! Access through roles is the user's role assignments for the roles that
//! include the target (`user_roles` ⋈ `target_roles`), the same rows
//! authorization reads. It ends with the latest `expires_at` among the
//! active ones, and not at all while one of them has none. A ticket session
//! also ends at the ticket's expiry; one opened with a ticket issued for
//! role access ends at the earlier of the two (the role sweep closes those
//! too), any other ticket session only at the ticket's expiry.
//!
//! What is read is the state at that moment: an administrator, a cancelled
//! approval or a deleted role can still move or end the access later.

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId, WarpgateError};
use warpgate_db_entities::{TargetRoleAssignment, Ticket, UserRoleAssignment};

/// The two dates of one role assignment that end it
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Assignment {
    expires_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

impl Assignment {
    fn active(self, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|end| end > now)
    }

    /// When it stopped granting, for one that is not active: the earlier of
    /// its revocation and its end
    fn lost_at(self) -> Option<OffsetDateTime> {
        match (self.expires_at, self.revoked_at) {
            (Some(end), Some(revoked)) => Some(end.min(revoked)),
            (end, revoked) => end.or(revoked),
        }
    }

    /// It stopped granting by reaching its end, not by being revoked
    fn ended_by_expiry(self) -> bool {
        self.expires_at
            .is_some_and(|end| self.revoked_at.is_none_or(|revoked| end <= revoked))
    }
}

/// The end of access through roles
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoleEnd {
    /// No active assignment grants the target
    NoAccess,
    /// An active assignment without an end grants it
    Standing,
    Until(OffsetDateTime),
}

fn role_end(assignments: &[Assignment], now: OffsetDateTime) -> RoleEnd {
    let mut end = RoleEnd::NoAccess;
    for assignment in assignments.iter().filter(|a| a.active(now)) {
        end = match (end, assignment.expires_at) {
            (_, None) | (RoleEnd::Standing, _) => RoleEnd::Standing,
            (RoleEnd::NoAccess, Some(t)) => RoleEnd::Until(t),
            (RoleEnd::Until(u), Some(t)) => RoleEnd::Until(u.max(t)),
        };
    }
    end
}

/// Whether access through roles is gone because the assignment that granted
/// it last reached its end. Only losses at or after `since` (when the session
/// started) count: rows that ended earlier did not admit the session, and a
/// role or target removed outright leaves no row at all.
fn role_ended_by_expiry(
    assignments: &[Assignment],
    since: OffsetDateTime,
    now: OffsetDateTime,
) -> bool {
    if assignments.iter().any(|a| a.active(now)) {
        return false;
    }
    let lost: Vec<(OffsetDateTime, Assignment)> = assignments
        .iter()
        .filter_map(|a| a.lost_at().map(|at| (at, *a)))
        .filter(|(at, _)| *at >= since)
        .collect();
    let Some(last) = lost.iter().map(|(at, _)| *at).max() else {
        return false;
    };
    // Every assignment lost at that moment ended by expiry
    lost.iter()
        .filter(|(at, _)| *at == last)
        .all(|(_, a)| a.ended_by_expiry())
}

/// The user's assignments, in any state, of the roles that include the target
async fn assignments(
    db: &impl ConnectionTrait,
    user_id: UserId,
    target_id: TargetId,
) -> Result<Vec<Assignment>, WarpgateError> {
    let roles: Vec<RoleId> = TargetRoleAssignment::Entity::find()
        .filter(TargetRoleAssignment::Column::TargetId.eq(target_id))
        .all(db)
        .await?
        .into_iter()
        .map(|a| a.role_id)
        .collect();
    if roles.is_empty() {
        return Ok(vec![]);
    }
    Ok(UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(user_id))
        .filter(UserRoleAssignment::Column::RoleId.is_in(roles))
        .all(db)
        .await?
        .into_iter()
        .map(|a| Assignment {
            expires_at: a.expires_at,
            revoked_at: a.revoked_at,
        })
        .collect())
}

/// An end as RFC 3339 in UTC, the way the API writes times
/// (`2026-12-06T12:00:00Z`). `None` for a time RFC 3339 cannot hold
pub fn format_end(end: OffsetDateTime) -> Option<String> {
    end.to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// When the access ends, if it has an end. `None` also when there is no
/// access to state an end for (the session's ticket is gone, or no role
/// grants the target any more)
pub async fn access_ends_at(
    db: &impl ConnectionTrait,
    user_id: UserId,
    target_id: TargetId,
    ticket_id: Option<Uuid>,
) -> Result<Option<OffsetDateTime>, WarpgateError> {
    let now = OffsetDateTime::now_utc();
    let ticket = match ticket_id {
        Some(id) => match Ticket::Entity::find_by_id(id).one(db).await? {
            Some(ticket) => Some(ticket),
            None => return Ok(None),
        },
        None => None,
    };
    if let Some(ticket) = &ticket
        && ticket.origin != Ticket::TicketOrigin::RoleAccess
    {
        return Ok(ticket.expiry);
    }
    let roles = role_end(&assignments(db, user_id, target_id).await?, now);
    let expiry = ticket.and_then(|t| t.expiry);
    Ok(match roles {
        RoleEnd::NoAccess => None,
        RoleEnd::Standing => expiry,
        RoleEnd::Until(t) => Some(expiry.map_or(t, |e| e.min(t))),
    })
}

/// Whether the access a session started on at `since` ended by reaching its
/// recorded end: the ticket's expiry, or the end of the role assignment that
/// granted it last. Revoked, deleted or never-ending access is not.
pub async fn access_expired(
    db: &impl ConnectionTrait,
    user_id: UserId,
    target_id: TargetId,
    ticket_id: Option<Uuid>,
    since: OffsetDateTime,
) -> Result<bool, WarpgateError> {
    let now = OffsetDateTime::now_utc();
    if let Some(id) = ticket_id {
        let Some(ticket) = Ticket::Entity::find_by_id(id).one(db).await? else {
            return Ok(false);
        };
        if ticket.expiry.is_some_and(|end| end <= now) {
            return Ok(true);
        }
        if ticket.origin != Ticket::TicketOrigin::RoleAccess {
            return Ok(false);
        }
    }
    Ok(role_ended_by_expiry(
        &assignments(db, user_id, target_id).await?,
        since,
        now,
    ))
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn at(minutes: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20000) + Duration::minutes(minutes)
    }

    const fn until(end: Option<OffsetDateTime>) -> Assignment {
        Assignment {
            expires_at: end,
            revoked_at: None,
        }
    }

    const fn revoked(end: Option<OffsetDateTime>, at: OffsetDateTime) -> Assignment {
        Assignment {
            expires_at: end,
            revoked_at: Some(at),
        }
    }

    #[test]
    fn ends_are_written_like_the_api_writes_them() {
        let end = OffsetDateTime::parse(
            "2026-12-06T21:00:00+09:00",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert_eq!(format_end(end).as_deref(), Some("2026-12-06T12:00:00Z"));
        let precise = end + Duration::milliseconds(250);
        assert_eq!(
            format_end(precise).as_deref(),
            Some("2026-12-06T12:00:00.25Z")
        );
    }

    #[test]
    fn the_end_is_the_latest_active_one_and_standing_has_none() {
        let now = at(0);
        assert_eq!(role_end(&[], now), RoleEnd::NoAccess);
        assert_eq!(
            role_end(&[until(Some(at(10)))], now),
            RoleEnd::Until(at(10))
        );
        assert_eq!(
            role_end(&[until(Some(at(10))), until(Some(at(30)))], now),
            RoleEnd::Until(at(30))
        );
        assert_eq!(
            role_end(&[until(Some(at(10))), until(None)], now),
            RoleEnd::Standing
        );
        assert_eq!(
            role_end(&[until(None), until(Some(at(10)))], now),
            RoleEnd::Standing
        );
        // Revoked and already ended rows do not count, standing ones included
        assert_eq!(
            role_end(
                &[
                    until(Some(at(10))),
                    revoked(None, at(-5)),
                    revoked(Some(at(60)), at(-5)),
                    until(Some(at(-1))),
                    until(Some(at(0))),
                ],
                now
            ),
            RoleEnd::Until(at(10))
        );
        assert_eq!(
            role_end(&[until(Some(at(-1))), revoked(None, at(-5))], now),
            RoleEnd::NoAccess
        );
    }

    #[test]
    fn reaching_the_end_is_an_expiry() {
        let since = at(0);
        let now = at(20);
        assert!(role_ended_by_expiry(&[until(Some(at(10)))], since, now));
        // Two timed roles: the later end is what closed it
        assert!(role_ended_by_expiry(
            &[until(Some(at(5))), until(Some(at(10)))],
            since,
            now
        ));
        // Revoked after it had already ended: it ended by expiry
        assert!(role_ended_by_expiry(
            &[revoked(Some(at(10)), at(15))],
            since,
            now
        ));
        // An end moved to a time after the start and since reached
        assert!(role_ended_by_expiry(
            &[revoked(None, at(-30)), until(Some(at(1)))],
            since,
            now
        ));
    }

    #[test]
    fn anything_else_is_not_an_expiry() {
        let since = at(0);
        let now = at(20);
        // Still in force
        assert!(!role_ended_by_expiry(&[until(None)], since, now));
        assert!(!role_ended_by_expiry(&[until(Some(at(30)))], since, now));
        assert!(!role_ended_by_expiry(
            &[until(Some(at(10))), until(None)],
            since,
            now
        ));
        // Revoked before its end
        assert!(!role_ended_by_expiry(
            &[revoked(Some(at(30)), at(15))],
            since,
            now
        ));
        assert!(!role_ended_by_expiry(&[revoked(None, at(15))], since, now));
        // One expired, the one that granted it last was revoked later
        assert!(!role_ended_by_expiry(
            &[until(Some(at(5))), revoked(None, at(15))],
            since,
            now
        ));
        // Ended and revoked at the same moment: not only by expiry
        assert!(!role_ended_by_expiry(
            &[until(Some(at(15))), revoked(None, at(15))],
            since,
            now
        ));
        // The role or target was removed: only rows that ended before the
        // session started are left, or none
        assert!(!role_ended_by_expiry(&[until(Some(at(-5)))], since, now));
        assert!(!role_ended_by_expiry(&[], since, now));
    }

    #[cfg(feature = "sqlite")]
    mod db {
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database, DatabaseConnection};
        use time::Duration;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_entities::{Role, Target, User};
        use warpgate_db_migrations::migrate_database;

        use super::super::*;

        struct Fixture {
            db: DatabaseConnection,
            user: UserId,
            target: TargetId,
        }

        async fn fixture() -> Fixture {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let user = UserId(Uuid::new_v4());
            User::ActiveModel {
                id: Set(user),
                username: Set("someone".into()),
                description: Set(String::new()),
                credential_policy: Set(serde_json::json!({})),
                allowed_ip_ranges: Set(serde_json::Value::Null),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            let target = TargetId(Uuid::new_v4());
            Target::ActiveModel {
                id: Set(target),
                name: Set("db".into()),
                description: Set(String::new()),
                kind: Set(Target::TargetKind::Ssh),
                options: Set(serde_json::json!({})),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_requests_role_holders_only: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            Fixture { db, user, target }
        }

        /// A role, on the target or not, held with these dates
        async fn role(
            f: &Fixture,
            on_target: bool,
            expires_at: Option<OffsetDateTime>,
            revoked_at: Option<OffsetDateTime>,
        ) -> RoleId {
            let id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(id),
                name: Set(id.to_string()),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
                any_command: Set(true),
                secrets_unmasked: Set(false),
                marked_heavy: Set(false),
            }
            .insert(&f.db)
            .await
            .unwrap();
            if on_target {
                TargetRoleAssignment::ActiveModel {
                    target_id: Set(f.target),
                    role_id: Set(id),
                }
                .insert(&f.db)
                .await
                .unwrap();
            }
            UserRoleAssignment::ActiveModel {
                user_id: Set(f.user),
                role_id: Set(id),
                granted_at: Set(None),
                expires_at: Set(expires_at),
                revoked_at: Set(revoked_at),
            }
            .insert(&f.db)
            .await
            .unwrap();
            id
        }

        async fn ticket(
            f: &Fixture,
            origin: Ticket::TicketOrigin,
            expiry: Option<OffsetDateTime>,
        ) -> Uuid {
            let id = Uuid::new_v4();
            Ticket::ActiveModel {
                id: Set(id),
                secret_hash: Set(hash_secret(&id.to_string())),
                user_id: Set(f.user),
                description: Set(String::new()),
                target_id: Set(f.target),
                uses_left: Set(None),
                origin: Set(origin),
                expiry: Set(expiry),
                created: Set(OffsetDateTime::now_utc()),
            }
            .insert(&f.db)
            .await
            .unwrap();
            id
        }

        /// The one clock read of a test, in whole seconds so a round trip
        /// through the database compares equal. Every time a test stores
        /// or compares is derived from it
        fn base() -> OffsetDateTime {
            let now = OffsetDateTime::now_utc();
            now.replace_nanosecond(0).unwrap_or(now)
        }

        async fn ends(f: &Fixture, ticket: Option<Uuid>) -> Option<OffsetDateTime> {
            access_ends_at(&f.db, f.user, f.target, ticket)
                .await
                .unwrap()
        }

        async fn expired(f: &Fixture, ticket: Option<Uuid>, since: OffsetDateTime) -> bool {
            access_expired(&f.db, f.user, f.target, ticket, since)
                .await
                .unwrap()
        }

        #[tokio::test]
        async fn the_end_of_role_access() {
            let base = base();
            let later = |minutes: i64| base + Duration::minutes(minutes);
            let f = fixture().await;
            assert_eq!(ends(&f, None).await, None);
            // A role elsewhere does not count
            role(&f, false, Some(later(90)), None).await;
            assert_eq!(ends(&f, None).await, None);
            role(&f, true, Some(later(10)), None).await;
            assert_eq!(ends(&f, None).await, Some(later(10)));
            // Two roles: the later end
            role(&f, true, Some(later(30)), None).await;
            assert_eq!(ends(&f, None).await, Some(later(30)));
            // Revoked and already ended ones do not count
            role(&f, true, Some(later(60)), Some(later(-1))).await;
            role(&f, true, None, Some(later(-1))).await;
            role(&f, true, Some(later(-1)), None).await;
            assert_eq!(ends(&f, None).await, Some(later(30)));
            // Standing beside timed: no end
            role(&f, true, None, None).await;
            assert_eq!(ends(&f, None).await, None);
        }

        #[tokio::test]
        async fn the_end_of_ticket_access() {
            let base = base();
            let later = |minutes: i64| base + Duration::minutes(minutes);
            let f = fixture().await;
            let issued = ticket(&f, Ticket::TicketOrigin::AdminIssued, Some(later(20))).await;
            // A ticket for which no role is needed ends at its expiry alone
            assert_eq!(ends(&f, Some(issued)).await, Some(later(20)));
            role(&f, true, Some(later(5)), None).await;
            assert_eq!(ends(&f, Some(issued)).await, Some(later(20)));
            let unlimited = ticket(&f, Ticket::TicketOrigin::AdminIssued, None).await;
            assert_eq!(ends(&f, Some(unlimited)).await, None);
            // One issued for role access: the earlier of the two
            let role_bound = ticket(&f, Ticket::TicketOrigin::RoleAccess, Some(later(20))).await;
            assert_eq!(ends(&f, Some(role_bound)).await, Some(later(5)));
            let short = ticket(&f, Ticket::TicketOrigin::RoleAccess, Some(later(2))).await;
            assert_eq!(ends(&f, Some(short)).await, Some(later(2)));
            let endless = ticket(&f, Ticket::TicketOrigin::RoleAccess, None).await;
            assert_eq!(ends(&f, Some(endless)).await, Some(later(5)));
            role(&f, true, None, None).await;
            assert_eq!(ends(&f, Some(role_bound)).await, Some(later(20)));
            assert_eq!(ends(&f, Some(endless)).await, None);
            // A deleted ticket has nothing to state
            assert_eq!(ends(&f, Some(Uuid::new_v4())).await, None);
        }

        #[tokio::test]
        async fn a_role_that_reached_its_end_is_an_expiry() {
            let base = base();
            let later = |minutes: i64| base + Duration::minutes(minutes);
            let f = fixture().await;
            let since = later(-10);
            role(&f, true, Some(later(-1)), None).await;
            assert!(expired(&f, None, since).await);
            // Not if it was revoked before its end
            let g = fixture().await;
            role(&g, true, Some(later(30)), Some(later(-1))).await;
            assert!(!expired(&g, None, since).await);
            // Not while another role still grants the target
            role(&f, true, None, None).await;
            assert!(!expired(&f, None, since).await);
            // Not for rows that ended before the session started
            let h = fixture().await;
            role(&h, true, Some(later(-20)), None).await;
            assert!(!expired(&h, None, since).await);
        }

        /// An end an administrator moved counts as the end: moved to a time
        /// after the session started that has passed, it is an expiry
        #[tokio::test]
        async fn an_end_moved_by_an_administrator_counts_as_the_end() {
            let base = base();
            let later = |minutes: i64| base + Duration::minutes(minutes);
            let since = later(-10);
            for (moved_to, is_expiry) in [(later(-1), true), (later(-20), false)] {
                let f = fixture().await;
                let role = role(&f, true, Some(later(60)), None).await;
                assert!(!expired(&f, None, since).await);
                // What the admin API's update stores
                let mut assignment: UserRoleAssignment::ActiveModel =
                    UserRoleAssignment::Entity::find()
                        .filter(UserRoleAssignment::Column::UserId.eq(f.user))
                        .filter(UserRoleAssignment::Column::RoleId.eq(role))
                        .one(&f.db)
                        .await
                        .unwrap()
                        .unwrap()
                        .into();
                assignment.expires_at = Set(Some(moved_to));
                assignment.revoked_at = Set(None);
                assignment.update(&f.db).await.unwrap();
                assert_eq!(expired(&f, None, since).await, is_expiry, "{moved_to}");
            }
        }

        #[tokio::test]
        async fn a_ticket_that_reached_its_expiry_is_an_expiry() {
            let base = base();
            let later = |minutes: i64| base + Duration::minutes(minutes);
            let f = fixture().await;
            let since = later(-10);
            let gone = ticket(&f, Ticket::TicketOrigin::AdminIssued, Some(later(-1))).await;
            assert!(expired(&f, Some(gone), since).await);
            let valid = ticket(&f, Ticket::TicketOrigin::AdminIssued, Some(later(10))).await;
            assert!(!expired(&f, Some(valid), since).await);
            // A deleted ticket is not an expiry
            assert!(!expired(&f, Some(Uuid::new_v4()), since).await);
            // A ticket that needs no role ignores the roles
            role(&f, true, Some(later(-1)), None).await;
            assert!(!expired(&f, Some(valid), since).await);
            // One issued for role access also ends with the role
            let role_bound = ticket(&f, Ticket::TicketOrigin::RoleAccess, Some(later(10))).await;
            assert!(expired(&f, Some(role_bound), since).await);
        }
    }
}
