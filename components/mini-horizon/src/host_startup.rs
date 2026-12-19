//! Native-host startup budgets. Checking a configuration does not establish
//! an authority, recover durable state, or authorize application operations.

use std::io::Read;
use std::num::{NonZeroU64, NonZeroUsize};

use crate::native_host::{HostCapacity, NativeHost};

pub const MAX_HOST_CONFIG_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostStartupError {
    ConfigRead,
    ConfigTooLarge,
    InvalidConfig,
    UnknownCpuAvailability,
    InsufficientCpuAvailability,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostStartupConfig {
    cpu_slots: NonZeroUsize,
    memory_bytes: NonZeroU64,
    storage_bytes: NonZeroU64,
}

impl HostStartupConfig {
    /// Read the small, closed `mini-horizon-host/1` configuration. A trusted
    /// operator chooses the budgets; these are not inferred from host totals.
    pub fn read(input: impl Read) -> Result<Self, HostStartupError> {
        let mut bytes = Vec::new();
        input
            .take((MAX_HOST_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| HostStartupError::ConfigRead)?;
        if bytes.len() > MAX_HOST_CONFIG_BYTES {
            return Err(HostStartupError::ConfigTooLarge);
        }
        let config = std::str::from_utf8(&bytes).map_err(|_| HostStartupError::InvalidConfig)?;
        let mut lines = config.split_terminator('\n');
        if lines.next() != Some("mini-horizon-host/1") {
            return Err(HostStartupError::InvalidConfig);
        }
        let (mut cpu, mut memory, mut storage) = (None, None, None);
        for line in lines {
            let (key, value) = line
                .split_once('=')
                .ok_or(HostStartupError::InvalidConfig)?;
            let slot = match key {
                "cpu_slots" => &mut cpu,
                "memory_bytes" => &mut memory,
                "storage_bytes" => &mut storage,
                _ => return Err(HostStartupError::InvalidConfig),
            };
            if slot.is_some()
                || value.starts_with('0')
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(HostStartupError::InvalidConfig);
            }
            *slot = Some(
                value
                    .parse::<NonZeroU64>()
                    .map_err(|_| HostStartupError::InvalidConfig)?,
            );
        }
        let cpu_slots = cpu
            .and_then(|value| usize::try_from(value.get()).ok())
            .and_then(NonZeroUsize::new)
            .ok_or(HostStartupError::InvalidConfig)?;
        Ok(Self {
            cpu_slots,
            memory_bytes: memory.ok_or(HostStartupError::InvalidConfig)?,
            storage_bytes: storage.ok_or(HostStartupError::InvalidConfig)?,
        })
    }

    /// Prepare the existing inert native reservation host for this process.
    /// Refuse unavailable CPU capacity or an oversized configured budget;
    /// never silently select different capacity. This is not OS isolation.
    pub fn prepare(self) -> Result<NativeHost, HostStartupError> {
        self.prepare_on(HostCapacity::detect().parallelism)
    }

    fn prepare_on(self, available: Option<NonZeroUsize>) -> Result<NativeHost, HostStartupError> {
        let detected = available.ok_or(HostStartupError::UnknownCpuAvailability)?;
        if detected < self.cpu_slots {
            return Err(HostStartupError::InsufficientCpuAvailability);
        }
        Ok(NativeHost::new(
            HostCapacity {
                parallelism: Some(detected),
                memory_bytes: Some(self.memory_bytes.get()),
                storage_bytes: Some(self.storage_bytes.get()),
            },
            self.cpu_slots,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_budgets_prepare_the_native_host_without_hidden_capacity_defaults() {
        let config = HostStartupConfig::read(
            &b"mini-horizon-host/1\ncpu_slots=2\nmemory_bytes=4096\nstorage_bytes=1024\n"[..],
        )
        .unwrap();
        assert!(matches!(
            config.prepare_on(None),
            Err(HostStartupError::UnknownCpuAvailability)
        ));
        assert!(matches!(
            config.prepare_on(NonZeroUsize::new(1)),
            Err(HostStartupError::InsufficientCpuAvailability)
        ));
        let host = config.prepare_on(NonZeroUsize::new(4)).unwrap();
        assert_eq!(host.usage().cpu_limit, NonZeroUsize::new(2));
        assert_eq!(host.usage().memory_limit_bytes, Some(4096));
        assert_eq!(host.usage().storage_limit_bytes, Some(1024));
        assert_eq!(host.usage().active_reservations, 0);
    }
}
