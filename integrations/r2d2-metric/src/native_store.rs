//! Single-record native SSDB adapter for the canonical durable R2D2 metric.
//! A separately enrolled, owner-selected table is required; no schema or
//! grant is created by opening it. No retry on an ambiguous native mutation.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use amf_storage::{KvStore, SsdbKvStore};
use r2d2_bridge::durable_metric::{DurableMetricError, MetricStore, StoredMetric};
use std::path::Path;

const MAGIC: &[u8; 8] = b"ZHR2MET1";
const ROW: &str = "r2d2.metric.state";
const MAX: usize = 8192;
type Result<T> = std::result::Result<T, DurableMetricError>;

pub struct NativeMetricStore {
    storage: SsdbKvStore,
}
impl NativeMetricStore {
    pub fn open(connection: impl AsRef<Path>, table: &str) -> Result<Self> {
        Ok(Self {
            storage: SsdbKvStore::open_table(connection, table)
                .map_err(|_| DurableMetricError::Store)?,
        })
    }

    /// Explicit one-time provisioning by the already-authorized operator.
    /// The bytes must come from canonical initial_metric_state. No overwrite.
    pub fn provision(&mut self, checkpoint: &[u8]) -> Result<StoredMetric> {
        let bytes = encode(1, checkpoint)?;
        self.storage
            .compare_put(ROW, None, &bytes)
            .map_err(|_| DurableMetricError::OutcomeUnknown)?;
        let found = self
            .current()
            .map_err(|_| DurableMetricError::OutcomeUnknown)?;
        if found.version != 1 || found.bytes != checkpoint {
            return Err(DurableMetricError::OutcomeUnknown);
        }
        Ok(found)
    }
}
fn encode(version: u64, checkpoint: &[u8]) -> Result<Vec<u8>> {
    if version == 0 || checkpoint.is_empty() || checkpoint.len() > MAX - 16 {
        return Err(DurableMetricError::Capacity);
    }
    let mut row = MAGIC.to_vec();
    row.extend(version.to_be_bytes());
    row.extend(checkpoint);
    Ok(row)
}
fn decode(row: &[u8]) -> Result<StoredMetric> {
    if row.len() <= 16 || row.len() > MAX || &row[..8] != MAGIC {
        return Err(DurableMetricError::Invalid);
    }
    let version = u64::from_be_bytes(row[8..16].try_into().unwrap());
    if version == 0 {
        return Err(DurableMetricError::Invalid);
    }
    Ok(StoredMetric {
        version,
        bytes: row[16..].to_vec(),
    })
}
impl MetricStore for NativeMetricStore {
    fn current(&mut self) -> Result<StoredMetric> {
        let row = self
            .storage
            .get(ROW)
            .map_err(|_| DurableMetricError::Store)?
            .ok_or(DurableMetricError::Authority)?;
        decode(&row)
    }
    fn compare_put(&mut self, expected: u64, next: &[u8]) -> Result<StoredMetric> {
        let current = self
            .storage
            .get(ROW)
            .map_err(|_| DurableMetricError::Store)?
            .ok_or(DurableMetricError::Authority)?;
        if decode(&current)?.version != expected {
            return Err(DurableMetricError::OutcomeUnknown);
        }
        let version = expected
            .checked_add(1)
            .ok_or(DurableMetricError::Capacity)?;
        let row = encode(version, next)?;
        self.storage
            .compare_put(ROW, Some(&current), &row)
            .map_err(|_| DurableMetricError::OutcomeUnknown)?;
        let found = self
            .current()
            .map_err(|_| DurableMetricError::OutcomeUnknown)?;
        if found.version != version || found.bytes != next {
            return Err(DurableMetricError::OutcomeUnknown);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_record_codec() {
        let row = encode(4, &[1, 2]).unwrap();
        assert_eq!(
            decode(&row).unwrap(),
            StoredMetric {
                version: 4,
                bytes: vec![1, 2]
            }
        );
        assert!(decode(&row[..15]).is_err());
        assert!(encode(0, &[1]).is_err());
        assert!(encode(1, &[0; MAX]).is_err());
    }
}
