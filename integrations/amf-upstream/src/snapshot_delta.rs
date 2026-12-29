//! Bounded exact snapshot delta codec. No authority, disk or transport here.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! A delta never becomes a current durable record until the existing native
//! head CAS and independent witness publication have verified the full digest.
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const BLOCK: usize = 4096;
const BASE: u64 = 257;
const MAGIC: &[u8; 8] = b"ZHDLT001";
const HEADER: usize = 8 + 8 + 8 + 32 + 32 + 4;
pub const MAX_DELTA_BYTES: usize = 64 * 1024;
const MAX_STATE: usize = 64 * 1024 * 1024;
const MAX_OPS: usize = 4096;
const MAX_CANDIDATES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaError {
    Limit,
    Malformed,
    WrongBase,
}
fn hash(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |h, v| {
        h.wrapping_mul(BASE).wrapping_add(u64::from(*v) + 1)
    })
}
fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

struct Encoder {
    data: Vec<u8>,
    ops: u32,
}
impl Encoder {
    fn emit(&mut self, tag: u8, meta: &[u8], literal: &[u8]) -> Result<(), DeltaError> {
        if self.ops as usize >= MAX_OPS
            || self
                .data
                .len()
                .saturating_add(1 + meta.len())
                .saturating_add(literal.len())
                > MAX_DELTA_BYTES
        {
            return Err(DeltaError::Limit);
        }
        self.data.push(tag);
        self.data.extend_from_slice(meta);
        self.data.extend_from_slice(literal);
        self.ops += 1;
        Ok(())
    }
    fn literal(&mut self, b: &[u8]) -> Result<(), DeltaError> {
        if b.is_empty() {
            return Ok(());
        }
        self.emit(2, &(b.len() as u32).to_be_bytes(), b)
    }
    fn copy(&mut self, offset: usize, len: usize) -> Result<(), DeltaError> {
        let mut meta = [0; 12];
        meta[..8].copy_from_slice(&(offset as u64).to_be_bytes());
        meta[8..].copy_from_slice(&(len as u32).to_be_bytes());
        self.emit(1, &meta, &[])
    }
}

/// Find exact copy runs even after inserted bytes shift the old block
/// alignment. Rolling hashes only nominate candidates; full byte comparison
/// is mandatory. Comparison work and output are explicitly bounded.
pub fn encode_delta(old: &[u8], new: &[u8]) -> Result<Vec<u8>, DeltaError> {
    if old.is_empty() || new.is_empty() || old.len() > MAX_STATE || new.len() > MAX_STATE {
        return Err(DeltaError::Limit);
    }
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();
    for pos in (0..=old.len().saturating_sub(BLOCK)).step_by(BLOCK) {
        if pos + BLOCK > old.len() {
            break;
        }
        let candidates = index.entry(hash(&old[pos..pos + BLOCK])).or_default();
        if candidates.len() < MAX_CANDIDATES {
            candidates.push(pos);
        }
    }
    let mut out = Encoder {
        data: Vec::with_capacity(HEADER),
        ops: 0,
    };
    out.data.extend_from_slice(MAGIC);
    out.data
        .extend_from_slice(&(old.len() as u64).to_be_bytes());
    out.data
        .extend_from_slice(&(new.len() as u64).to_be_bytes());
    out.data.extend_from_slice(&sha(old));
    out.data.extend_from_slice(&sha(new));
    out.data.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(out.data.len(), HEADER);
    let high = (0..BLOCK - 1).fold(1u64, |v, _| v.wrapping_mul(BASE));
    let max_work = (old.len() + new.len())
        .saturating_mul(8)
        .saturating_add(BLOCK);
    let mut work = 0usize;
    let mut pos = 0usize;
    let mut literal = 0usize;
    let mut rolling = None;
    while pos + BLOCK <= new.len() {
        let h = rolling.unwrap_or_else(|| hash(&new[pos..pos + BLOCK]));
        let mut best = None;
        if let Some(candidates) = index.get(&h) {
            for &from in candidates {
                work = work.saturating_add(BLOCK);
                if work > max_work {
                    return Err(DeltaError::Limit);
                }
                if old[from..from + BLOCK] != new[pos..pos + BLOCK] {
                    continue;
                }
                let mut length = BLOCK;
                while from + length < old.len()
                    && pos + length < new.len()
                    && old[from + length] == new[pos + length]
                {
                    length += 1;
                    work += 1;
                    if work > max_work {
                        return Err(DeltaError::Limit);
                    }
                }
                if best.is_none_or(|(_, n)| length > n) {
                    best = Some((from, length));
                }
            }
        }
        if let Some((from, len)) = best {
            out.literal(&new[literal..pos])?;
            out.copy(from, len)?;
            pos += len;
            literal = pos;
            rolling = None;
        } else {
            if pos + 1 - literal > MAX_DELTA_BYTES {
                return Err(DeltaError::Limit);
            }
            rolling = if pos + BLOCK < new.len() {
                Some(
                    h.wrapping_sub((u64::from(new[pos]) + 1).wrapping_mul(high))
                        .wrapping_mul(BASE)
                        .wrapping_add(u64::from(new[pos + BLOCK]) + 1),
                )
            } else {
                None
            };
            pos += 1;
        }
    }
    out.literal(&new[literal..])?;
    if out.ops == 0 {
        return Err(DeltaError::Malformed);
    }
    out.data[HEADER - 4..HEADER].copy_from_slice(&out.ops.to_be_bytes());
    Ok(out.data)
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], DeltaError> {
    if n > b.len() {
        return Err(DeltaError::Malformed);
    }
    let (a, rest) = b.split_at(n);
    *b = rest;
    Ok(a)
}
fn number(b: &mut &[u8]) -> Result<usize, DeltaError> {
    usize::try_from(u64::from_be_bytes(
        take(b, 8)?.try_into().map_err(|_| DeltaError::Malformed)?,
    ))
    .map_err(|_| DeltaError::Limit)
}
fn count(b: &mut &[u8]) -> Result<usize, DeltaError> {
    Ok(u32::from_be_bytes(take(b, 4)?.try_into().map_err(|_| DeltaError::Malformed)?) as usize)
}

/// Apply a patch only to an exact authenticated old payload. Validate full
/// output length and digest, op count, copy bounds, literals and exhaustion.
pub fn apply_delta(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, DeltaError> {
    if patch.len() > MAX_DELTA_BYTES || patch.len() < HEADER {
        return Err(DeltaError::Limit);
    }
    let mut b = patch;
    if take(&mut b, 8)? != MAGIC {
        return Err(DeltaError::Malformed);
    }
    let oldlen = number(&mut b)?;
    let newlen = number(&mut b)?;
    if !(1..=MAX_STATE).contains(&oldlen) || !(1..=MAX_STATE).contains(&newlen) {
        return Err(DeltaError::Limit);
    }
    let oldsha = take(&mut b, 32)?;
    let newsha = take(&mut b, 32)?;
    if old.len() != oldlen || sha(old).as_slice() != oldsha {
        return Err(DeltaError::WrongBase);
    }
    let ops = count(&mut b)?;
    if ops == 0 || ops > MAX_OPS {
        return Err(DeltaError::Malformed);
    }
    let mut out = Vec::with_capacity(newlen);
    for _ in 0..ops {
        let tag = take(&mut b, 1)?[0];
        match tag {
            1 => {
                let offset = number(&mut b)?;
                let len = count(&mut b)?;
                if len == 0 || len > newlen - out.len() {
                    return Err(DeltaError::Malformed);
                }
                let end = offset.checked_add(len).ok_or(DeltaError::Malformed)?;
                out.extend_from_slice(old.get(offset..end).ok_or(DeltaError::Malformed)?);
            }
            2 => {
                let len = count(&mut b)?;
                if len == 0 || len > newlen - out.len() {
                    return Err(DeltaError::Malformed);
                }
                out.extend_from_slice(take(&mut b, len)?);
            }
            _ => return Err(DeltaError::Malformed),
        }
    }
    if !b.is_empty() || out.len() != newlen || sha(&out).as_slice() != newsha {
        return Err(DeltaError::Malformed);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(n: usize, mut state: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }
    #[test]
    fn actual_measured_size_two_shifted_changes_round_trip() {
        let size = 20_635_145;
        let old = fixture(size, 0x12834756);
        let mut new = old.clone();
        new.splice(24..31, b"new revision and prefix".iter().copied());
        let center = new.len() / 2;
        new.splice(center..center + 25, b"receipt metadata".iter().copied());
        let end = new.len() - 31;
        new.splice(end..end + 17, b"final audit state".iter().copied());
        let at = std::time::Instant::now();
        let patch = encode_delta(&old, &new).unwrap();
        assert!(patch.len() < MAX_DELTA_BYTES);
        assert_eq!(apply_delta(&old, &patch).unwrap(), new);
        println!(
            "DELTA-SCALE-PASS base_bytes={} patch_bytes={} elapsed_ms={}",
            old.len(),
            patch.len(),
            at.elapsed().as_millis()
        );
    }
    #[test]
    fn rejects_wrong_base_corruption_trailing_and_over_limit() {
        let old = fixture(131072, 0x621A);
        let mut new = old.clone();
        new[30..44].fill(5);
        let patch = encode_delta(&old, &new).unwrap();
        assert_eq!(apply_delta(&old, &patch).unwrap(), new);
        let mut wrong = old.clone();
        wrong[0] ^= 1;
        assert_eq!(apply_delta(&wrong, &patch), Err(DeltaError::WrongBase));
        let mut tampered = patch.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(apply_delta(&old, &tampered), Err(DeltaError::Malformed));
        let mut trailing = patch;
        trailing.push(0);
        assert_eq!(apply_delta(&old, &trailing), Err(DeltaError::Malformed));
        assert_eq!(
            encode_delta(&old, &fixture(old.len(), 0x719C)),
            Err(DeltaError::Limit)
        );
    }
}
