//! Bounded identity strings. Caller-supplied values are labels, not proof.

use crate::error::WorkloadError;

const MAX_ID_LEN: usize = 128;
const MAX_VERSION_LEN: usize = 64;

fn valid_label(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'.'
                || byte == b'-'
                || byte == b'_'
        })
}

/// Validate a bounded lowercase identity label.
pub fn parse_id(value: &str) -> Result<String, WorkloadError> {
    valid_label(value, MAX_ID_LEN)
        .then(|| value.to_owned())
        .ok_or(WorkloadError::InvalidIdentity)
}

/// Validate a bounded manifest or package version label.
pub fn parse_version(value: &str) -> Result<String, WorkloadError> {
    (!value.is_empty()
        && value.len() <= MAX_VERSION_LEN
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'_'
        }))
    .then(|| value.to_owned())
    .ok_or(WorkloadError::InvalidIdentity)
}

/// Absolute executable path with no interior NUL and a bounded length.
pub fn parse_executable(path: &str) -> Result<String, WorkloadError> {
    if path.is_empty()
        || path.len() > 4096
        || !path.starts_with('/')
        || path.as_bytes().contains(&0)
        || path.contains('\n')
    {
        return Err(WorkloadError::InvalidExecutable);
    }
    Ok(path.to_owned())
}
