use super::{datetime, table};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
    EmailVerifiedAt,
    SecurityVersion,
    IsAdmin,
    MfaSecret,
    MfaPending,
    MfaPendingExpiresAt,
    MfaLastStep,
}

#[derive(DeriveIden)]
enum AuthSessions {
    Table,
    Id,
    UserId,
    SecurityVersion,
    MfaVerified,
    CreatedAt,
    ExpiresAt,
    LastUsedAt,
    RevokedAt,
}

#[derive(DeriveIden)]
enum RefreshTokens {
    Table,
    TokenHash,
    SessionId,
    ConsumedAt,
}

#[derive(DeriveIden)]
enum AccountTokens {
    Table,
    TokenHash,
    UserId,
    Purpose,
    TargetEmail,
    SecurityVersion,
    ExpiresAt,
}

#[derive(DeriveIden)]
enum MfaRecoveryCodes {
    Table,
    UserId,
    CodeHash,
}

#[derive(DeriveIden)]
enum MailOutbox {
    Table,
    Id,
    Payload,
    Attempts,
    AvailableAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum AuthRateLimits {
    Table,
    Bucket,
    Hits,
    ExpiresAt,
}

fn cascade(
    name: &str,
    from: (impl IntoIden, impl IntoIden),
    to: (impl IntoIden, impl IntoIden),
) -> ForeignKeyCreateStatement {
    ForeignKey::create()
        .name(name)
        .from(from.0, from.1)
        .to(to.0, to.1)
        .on_delete(ForeignKeyAction::Cascade)
        .to_owned()
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .add_column(datetime(manager, Users::EmailVerifiedAt).null())
                    .add_column(
                        ColumnDef::new(Users::SecurityVersion)
                            .big_integer()
                            .not_null()
                            .default(0),
                    )
                    .add_column(
                        ColumnDef::new(Users::IsAdmin)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .add_column(ColumnDef::new(Users::MfaSecret).blob().null())
                    .add_column(ColumnDef::new(Users::MfaPending).blob().null())
                    .add_column(datetime(manager, Users::MfaPendingExpiresAt).null())
                    .add_column(
                        ColumnDef::new(Users::MfaLastStep)
                            .big_integer()
                            .not_null()
                            .default(-1),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                table(manager, AuthSessions::Table)
                    .col(
                        ColumnDef::new(AuthSessions::Id)
                            .char_len(36)
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(AuthSessions::UserId).char_len(36).not_null())
                    .col(
                        ColumnDef::new(AuthSessions::SecurityVersion)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(AuthSessions::MfaVerified)
                            .boolean()
                            .not_null(),
                    )
                    .col(datetime(manager, AuthSessions::CreatedAt).not_null())
                    .col(datetime(manager, AuthSessions::ExpiresAt).not_null())
                    .col(datetime(manager, AuthSessions::LastUsedAt).not_null())
                    .col(datetime(manager, AuthSessions::RevokedAt).null())
                    .foreign_key(&mut cascade(
                        "auth_sessions_user_fk",
                        (AuthSessions::Table, AuthSessions::UserId),
                        (Users::Table, Users::Id),
                    ))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("sessions_user")
                    .table(AuthSessions::Table)
                    .col(AuthSessions::UserId)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                table(manager, RefreshTokens::Table)
                    .col(
                        ColumnDef::new(RefreshTokens::TokenHash)
                            .char_len(64)
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(RefreshTokens::SessionId)
                            .char_len(36)
                            .not_null(),
                    )
                    .col(datetime(manager, RefreshTokens::ConsumedAt).null())
                    .foreign_key(&mut cascade(
                        "refresh_tokens_session_fk",
                        (RefreshTokens::Table, RefreshTokens::SessionId),
                        (AuthSessions::Table, AuthSessions::Id),
                    ))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("refresh_tokens_session")
                    .table(RefreshTokens::Table)
                    .col(RefreshTokens::SessionId)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                table(manager, AccountTokens::Table)
                    .col(
                        ColumnDef::new(AccountTokens::TokenHash)
                            .char_len(64)
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(AccountTokens::UserId)
                            .char_len(36)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(AccountTokens::Purpose)
                            .string_len(16)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(AccountTokens::TargetEmail)
                            .string_len(255)
                            .null(),
                    )
                    .col(
                        ColumnDef::new(AccountTokens::SecurityVersion)
                            .big_integer()
                            .not_null(),
                    )
                    .col(datetime(manager, AccountTokens::ExpiresAt).not_null())
                    .foreign_key(&mut cascade(
                        "account_tokens_user_fk",
                        (AccountTokens::Table, AccountTokens::UserId),
                        (Users::Table, Users::Id),
                    ))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("account_tokens_user")
                    .table(AccountTokens::Table)
                    .col(AccountTokens::UserId)
                    .col(AccountTokens::Purpose)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                table(manager, MfaRecoveryCodes::Table)
                    .col(
                        ColumnDef::new(MfaRecoveryCodes::UserId)
                            .char_len(36)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(MfaRecoveryCodes::CodeHash)
                            .char_len(64)
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(MfaRecoveryCodes::UserId)
                            .col(MfaRecoveryCodes::CodeHash),
                    )
                    .foreign_key(&mut cascade(
                        "mfa_recovery_codes_user_fk",
                        (MfaRecoveryCodes::Table, MfaRecoveryCodes::UserId),
                        (Users::Table, Users::Id),
                    ))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                table(manager, MailOutbox::Table)
                    .col(
                        ColumnDef::new(MailOutbox::Id)
                            .char_len(36)
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(MailOutbox::Payload).blob().not_null())
                    .col(
                        ColumnDef::new(MailOutbox::Attempts)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(datetime(manager, MailOutbox::AvailableAt).not_null())
                    .col(datetime(manager, MailOutbox::CreatedAt).not_null())
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("outbox_available")
                    .table(MailOutbox::Table)
                    .col(MailOutbox::AvailableAt)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                table(manager, AuthRateLimits::Table)
                    .col(
                        ColumnDef::new(AuthRateLimits::Bucket)
                            .char_len(64)
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(AuthRateLimits::Hits).integer().not_null())
                    .col(datetime(manager, AuthRateLimits::ExpiresAt).not_null())
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("rate_expiry")
                    .table(AuthRateLimits::Table)
                    .col(AuthRateLimits::ExpiresAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            AuthRateLimits::Table.into_iden(),
            MailOutbox::Table.into_iden(),
            MfaRecoveryCodes::Table.into_iden(),
            AccountTokens::Table.into_iden(),
            RefreshTokens::Table.into_iden(),
            AuthSessions::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .drop_column(Users::EmailVerifiedAt)
                    .drop_column(Users::SecurityVersion)
                    .drop_column(Users::IsAdmin)
                    .drop_column(Users::MfaSecret)
                    .drop_column(Users::MfaPending)
                    .drop_column(Users::MfaPendingExpiresAt)
                    .drop_column(Users::MfaLastStep)
                    .to_owned(),
            )
            .await
    }
}
