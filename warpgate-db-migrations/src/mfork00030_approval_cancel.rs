//! Cancelling an approval: which approval of a role request granted (or
//! extended) a role assignment, and what the assignment held outside
//! requests when it was approved; who cancelled a login approval and when;
//! and the Slack reply with the cancel button under each approved post. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum RoleRequestGrants {
    Table,
    RequestId,
    UserId,
    RoleId,
    GrantedAt,
    EndsAt,
    Changed,
    AssignedStanding,
    AssignedUntil,
    CancelledAt,
    CancelledByUserId,
    RoleKept,
}

#[derive(DeriveIden)]
enum SessionApprovalRequests {
    Table,
    CancelledAt,
    CancelledByUserId,
    CancelledByUsername,
}

#[derive(DeriveIden)]
enum SlackApprovalReplies {
    Table,
    Id,
    Kind,
    RefId,
    ChannelId,
    ThreadTs,
    MessageTs,
    Shown,
    Created,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use RoleRequestGrants as G;
        use SessionApprovalRequests as S;
        use SlackApprovalReplies as R;
        // Approvals made before this have no row: what they granted is not
        // known, so they cannot be cancelled
        manager
            .create_table(
                Table::create()
                    .table(G::Table)
                    .col(ColumnDef::new(G::RequestId).uuid().not_null().primary_key())
                    .col(ColumnDef::new(G::UserId).uuid().not_null())
                    .col(ColumnDef::new(G::RoleId).uuid().not_null())
                    .col(
                        ColumnDef::new(G::GrantedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(G::EndsAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(G::Changed).boolean().not_null())
                    .col(ColumnDef::new(G::AssignedStanding).boolean().not_null())
                    .col(
                        ColumnDef::new(G::AssignedUntil)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(G::CancelledAt)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .col(ColumnDef::new(G::CancelledByUserId).uuid().null())
                    .col(ColumnDef::new(G::RoleKept).boolean().null())
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_role_request_grants_assignment")
                    .table(G::Table)
                    .col(G::UserId)
                    .col(G::RoleId)
                    .to_owned(),
            )
            .await?;
        for column in [
            ColumnDef::new(S::CancelledAt)
                .timestamp_with_time_zone()
                .null()
                .to_owned(),
            ColumnDef::new(S::CancelledByUserId)
                .uuid()
                .null()
                .to_owned(),
            ColumnDef::new(S::CancelledByUsername)
                .string()
                .null()
                .to_owned(),
        ] {
            // One column per statement: SQLite adds one at a time
            manager
                .alter_table(Table::alter().table(S::Table).add_column(column).to_owned())
                .await?;
        }
        manager
            .create_table(
                Table::create()
                    .table(R::Table)
                    .col(ColumnDef::new(R::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(R::Kind).string_len(16).not_null())
                    .col(ColumnDef::new(R::RefId).uuid().not_null())
                    .col(ColumnDef::new(R::ChannelId).string_len(32).not_null())
                    .col(ColumnDef::new(R::ThreadTs).string_len(32).not_null())
                    .col(ColumnDef::new(R::MessageTs).string_len(32).not_null())
                    .col(ColumnDef::new(R::Shown).string_len(16).not_null())
                    .col(
                        ColumnDef::new(R::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;
        // One reply per approval
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_approval_replies_ref")
                    .table(R::Table)
                    .col(R::Kind)
                    .col(R::RefId)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use SessionApprovalRequests as S;
        manager
            .drop_table(Table::drop().table(SlackApprovalReplies::Table).to_owned())
            .await?;
        for column in [S::CancelledAt, S::CancelledByUserId, S::CancelledByUsername] {
            manager
                .alter_table(
                    Table::alter()
                        .table(S::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        manager
            .drop_table(Table::drop().table(RoleRequestGrants::Table).to_owned())
            .await
    }
}
