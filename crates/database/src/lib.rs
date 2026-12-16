use {{crate_name}}_config as config;

pub mod pool;
pub mod transaction;

use time::{OffsetDateTime, PrimitiveDateTime};

pub fn now() -> PrimitiveDateTime {
    let now = OffsetDateTime::now_utc();
    let now = now
        .replace_nanosecond(now.nanosecond() / 1_000 * 1_000)
        .unwrap_or(now);
    PrimitiveDateTime::new(now.date(), now.time())
}
