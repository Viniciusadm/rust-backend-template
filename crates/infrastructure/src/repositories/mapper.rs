use time::PrimitiveDateTime;

use crate::domain::{DomainId, Email, NonEmptyString, UtcDateTime};
use crate::errors::AppError;

pub fn id(value: String) -> Result<DomainId, AppError> {
    Ok(DomainId::new(value)?)
}

pub fn non_empty(value: String, field: &'static str) -> Result<NonEmptyString, AppError> {
    Ok(NonEmptyString::new(value, field)?)
}

pub fn email(value: String) -> Result<Email, AppError> {
    Ok(Email::new(value)?)
}

pub fn datetime(value: PrimitiveDateTime) -> Result<UtcDateTime, AppError> {
    Ok(UtcDateTime::new_iso8601(
        value
            .assume_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| AppError::Internal("date formatting failed".into()))?,
    )?)
}

pub fn opt_datetime(value: Option<PrimitiveDateTime>) -> Result<Option<UtcDateTime>, AppError> {
    value.map(datetime).transpose()
}
