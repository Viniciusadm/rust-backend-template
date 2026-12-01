mod m0001_create_users;
mod m0002_security;
mod m0003_cache;

use sea_orm_migration::{
    prelude::*,
    sea_orm::{DatabaseBackend, sea_query::extension::mysql::MySqlType},
};

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m0001_create_users::Migration),
            Box::new(m0002_security::Migration),
            Box::new(m0003_cache::Migration),
        ]
    }
}

fn mysql(manager: &SchemaManager) -> bool {
    manager.get_database_backend() == DatabaseBackend::MySql
}

fn datetime<T: IntoIden>(manager: &SchemaManager, name: T) -> ColumnDef {
    let mut column = ColumnDef::new(name);
    if mysql(manager) {
        column.custom(Alias::new("DATETIME(6)"));
    } else {
        column.date_time();
    }
    column
}

fn medium_blob<T: IntoIden>(manager: &SchemaManager, name: T) -> ColumnDef {
    let mut column = ColumnDef::new(name);
    if mysql(manager) {
        column.custom(MySqlType::MediumBlob);
    } else {
        column.blob();
    }
    column
}

fn table(manager: &SchemaManager, name: impl IntoIden) -> TableCreateStatement {
    let mut table = Table::create();
    table.table(name);
    if mysql(manager) {
        table
            .engine("InnoDB")
            .character_set("utf8mb4")
            .collate("utf8mb4_unicode_ci");
    }
    table
}

fn binary_keys(manager: &SchemaManager, mut table: TableCreateStatement) -> TableCreateStatement {
    if mysql(manager) {
        table.collate("utf8mb4_bin");
    }
    table
}
