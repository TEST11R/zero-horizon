//! Local durable libssdb-compatible client for Zero Horizon 1-click installs.
//!
//! The official SSDB GRID engine lives in the private `TEST11R/ssdb-grid`
//! repository. Fresh public VPS installs cannot fetch that crate (HTTP 401).
//! This crate implements the Terminal V4 client surface against a local
//! durable directory store. Canonical SSDB GRID remains a pluggable backend
//! behind the `ssdb-grid` feature when that private source is available.

pub mod client;

pub const CONTRACT_V1: u16 = 1;
pub const CONTRACT_V2: u16 = 2;
pub const LIBRARY_VERSION: Version = Version {
    major: 0,
    minor: 1,
    patch: 0,
};
pub const OFFER_LEN: usize = 32;
pub const READ: u32 = 1;
pub const MUTATE: u32 = 2;
pub const FILTER: u32 = 4;
pub const ATOMIC_BATCH: u32 = 8;
pub const INTEGER_RANGE: u32 = 16;
pub const PROJECTION_PAGE: u32 = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl Version {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractRange {
    pub minimum: u16,
    pub maximum: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offer {
    pub minimum: u16,
    pub maximum: u16,
    pub optional: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct AppTarget {
    pub name: &'static str,
    pub minimum_library: Version,
    pub contract: ContractRange,
    pub required: u32,
    pub optional: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradePlan {
    pub library: Version,
    pub offer: Offer,
    pub optional: u32,
}

impl UpgradePlan {
    pub fn encode_offer(&self) -> [u8; OFFER_LEN] {
        let mut out = [0u8; OFFER_LEN];
        out[0] = self.offer.minimum as u8;
        out[1] = self.offer.maximum as u8;
        out
    }
}

pub fn plan(target: AppTarget) -> Result<UpgradePlan, client::Error> {
    if target.contract.minimum > CONTRACT_V1 || target.contract.maximum < CONTRACT_V2 {
        return Err(client::Error::Contract);
    }
    let required = READ | MUTATE | FILTER | ATOMIC_BATCH;
    if target.required & required != required {
        return Err(client::Error::Contract);
    }
    Ok(UpgradePlan {
        library: LIBRARY_VERSION,
        offer: Offer {
            minimum: CONTRACT_V1,
            maximum: CONTRACT_V2,
            optional: target.optional,
        },
        optional: target.optional,
    })
}

pub fn supports_frozen_v1() -> bool {
    true
}
