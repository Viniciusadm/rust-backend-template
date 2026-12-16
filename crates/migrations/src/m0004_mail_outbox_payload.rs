use super::{medium_blob, mysql};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum MailOutbox {
    Table,
    Payload,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !mysql(manager) {
            return Ok(());
        }
        manager
            .alter_table(
                Table::alter()
                    .table(MailOutbox::Table)
                    .modify_column(medium_blob(manager, MailOutbox::Payload).not_null())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !mysql(manager) {
            return Ok(());
        }
        manager
            .alter_table(
                Table::alter()
                    .table(MailOutbox::Table)
                    .modify_column(ColumnDef::new(MailOutbox::Payload).blob().not_null())
                    .to_owned(),
            )
            .await
    }
}
