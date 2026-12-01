use {{crate_name}}::{
    cache::{Cache, DatabaseStore, RedisStore},
    config::RedisConfig,
    database::migrations::Migrator,
};

use sea_orm::Database;
use sea_orm_migration::MigratorTrait;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Profile {
    id: u32,
    name: String,
}

fn unique_prefix() -> String {
    format!("t{}_", uuid::Uuid::new_v4().simple())
}

async fn contract(cache: Cache) {
    let profile = Profile {
        id: 1,
        name: "Ana".into(),
    };
    assert_eq!(cache.get::<Profile>("missing").await.unwrap(), None);
    cache
        .put("profile", &profile, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(
        cache.get::<Profile>("profile").await.unwrap(),
        Some(profile)
    );
    assert!(
        !cache
            .add("profile", &1, Duration::from_secs(60))
            .await
            .unwrap()
    );
    assert!(
        cache
            .add("fresh", &1, Duration::from_secs(60))
            .await
            .unwrap()
    );

    cache
        .put("short", &"x", Duration::from_millis(1100))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(cache.get::<String>("short").await.unwrap(), None);
    assert!(
        cache
            .add("short", &"y", Duration::from_secs(60))
            .await
            .unwrap()
    );

    assert_eq!(cache.increment("hits", 1).await.unwrap(), 1);
    assert_eq!(cache.increment("hits", 5).await.unwrap(), 6);
    assert_eq!(cache.decrement("hits", 2).await.unwrap(), 4);
    assert_eq!(cache.get::<i64>("hits").await.unwrap(), Some(4));

    let value = cache
        .remember("computed", Duration::from_secs(60), || async {
            Ok(vec![1, 2, 3])
        })
        .await
        .unwrap();
    assert_eq!(value, vec![1, 2, 3]);
    let cached = cache
        .remember("computed", Duration::from_secs(60), || async {
            Ok(vec![9])
        })
        .await
        .unwrap();
    assert_eq!(cached, vec![1, 2, 3]);

    cache.forever("kept", &true).await.unwrap();
    assert_eq!(cache.pull::<bool>("kept").await.unwrap(), Some(true));
    assert!(!cache.has("kept").await.unwrap());
    assert!(cache.forget("fresh").await.unwrap());
    assert!(!cache.forget("fresh").await.unwrap());

    cache.flush().await.unwrap();
    assert!(!cache.has("profile").await.unwrap());
    assert!(!cache.has("hits").await.unwrap());
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to a disposable MySQL 8 or PostgreSQL database"]
async fn database_store_honours_contract() {
    let url =
        std::env::var("TEST_DATABASE_URL").expect("set TEST_DATABASE_URL to a disposable database");
    let pool = Database::connect(url).await.unwrap();
    Migrator::up(&pool, None).await.unwrap();
    let prefix = unique_prefix();
    let other = Cache::new(Arc::new(DatabaseStore::new(pool.clone())), unique_prefix());
    other.forever("survivor", &1).await.unwrap();
    contract(Cache::new(Arc::new(DatabaseStore::new(pool)), prefix)).await;
    assert!(other.has("survivor").await.unwrap());
    other.flush().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_REDIS_PORT pointing to a disposable Redis on 127.0.0.1"]
async fn redis_store_honours_contract() {
    let port = std::env::var("TEST_REDIS_PORT")
        .expect("set TEST_REDIS_PORT to a disposable Redis")
        .parse()
        .unwrap();
    let config = RedisConfig {
        host: "127.0.0.1".into(),
        port,
        username: String::new(),
        password: String::new(),
        database: 0,
        tls: false,
    };
    let store = Arc::new(RedisStore::connect(&config).await.unwrap());
    let other = Cache::new(store.clone(), unique_prefix());
    other.forever("survivor", &1).await.unwrap();
    contract(Cache::new(store, unique_prefix())).await;
    assert!(other.has("survivor").await.unwrap());
    other.flush().await.unwrap();
}
