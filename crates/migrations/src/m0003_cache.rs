use super::{binary_keys, datetime, medium_blob, table};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum CacheEntries {
    Table,
    CacheKey,
    CacheValue,
    ExpiresAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                binary_keys(
                    manager,
                    table(manager, CacheEntries::Table)
                        .col(
                            ColumnDef::new(CacheEntries::CacheKey)
                                .string_len(255)
                                .not_null()
                                .primary_key(),
                        )
                        .col(medium_blob(manager, CacheEntries::CacheValue).not_null())
                        .col(datetime(manager, CacheEntries::ExpiresAt).null())
                        .to_owned(),
                )
                .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("cache_entries_expires")
                    .table(CacheEntries::Table)
                    .col(CacheEntries::ExpiresAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(CacheEntries::Table).to_owned())
            .await
    }
}
