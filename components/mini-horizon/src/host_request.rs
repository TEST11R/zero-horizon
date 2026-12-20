//! Bounded request and reply payloads for the local arithmetic pilot, not a transport
//! or authentication protocol. The host must authenticate the app, resolve
//! its exact installed record and grant scope, and set its own deadline.

use crate::bindings::ResourceScope;
use crate::local_runtime::RecoveredCheckedAdd;
use crate::tasks::CheckedAdd;
use std::{num::NonZeroU64, time::Instant};

#[cfg(target_os = "linux")]
pub mod linux_client;
#[cfg(target_os = "linux")]
pub mod linux_peer;
#[cfg(target_os = "linux")]
pub mod linux_relay;

pub const CHECKED_ADD_REQUEST_BYTES: usize = 32;
const CHECKED_ADD_PILOT: [u8; 8] = *b"MHADD001";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostRequestError {
    Length,
    Unsupported,
    InvalidRequestId,
}

/// The only app-supplied fields are a nonzero request ID and two operands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckedAddRequest {
    pub request_id: NonZeroU64,
    pub operands: CheckedAdd,
}

impl CheckedAddRequest {
    pub fn encode(self) -> [u8; CHECKED_ADD_REQUEST_BYTES] {
        let mut bytes = [0; CHECKED_ADD_REQUEST_BYTES];
        bytes[..8].copy_from_slice(&CHECKED_ADD_PILOT);
        bytes[8..16].copy_from_slice(&self.request_id.get().to_be_bytes());
        bytes[16..24].copy_from_slice(&self.operands.left.to_be_bytes());
        bytes[24..].copy_from_slice(&self.operands.right.to_be_bytes());
        bytes
    }

    /// Decode exactly one already-delimited payload. No prefix acceptance,
    /// allocation, fallback protocol, or implicit authorization.
    pub fn decode(input: &[u8]) -> Result<Self, HostRequestError> {
        let bytes = <&[u8; CHECKED_ADD_REQUEST_BYTES]>::try_from(input)
            .map_err(|_| HostRequestError::Length)?;
        if bytes[..8] != CHECKED_ADD_PILOT {
            return Err(HostRequestError::Unsupported);
        }
        let word = |range: std::ops::Range<usize>| {
            u64::from_be_bytes(bytes[range].try_into().expect("fixed eight-byte field"))
        };
        Ok(Self {
            request_id: NonZeroU64::new(word(8..16)).ok_or(HostRequestError::InvalidRequestId)?,
            operands: CheckedAdd {
                left: word(16..24),
                right: word(24..32),
            },
        })
    }

    /// Supply host-resolved routing, not values derived from app bytes.
    /// Runtime submission still requires installed identity and exact grants.
    pub fn with_host_scope(
        self,
        resource: &ResourceScope,
        deadline: Instant,
    ) -> RecoveredCheckedAdd<'_> {
        RecoveredCheckedAdd {
            resource,
            deadline,
            idempotency: self.request_id,
            operands: self.operands,
        }
    }
}

pub const CHECKED_ADD_REPLY_BYTES: usize = 24;
const CHECKED_ADD_REPLY: [u8; 8] = *b"MHRES001";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostReplyError {
    Length,
    Unsupported,
    WrongRequest,
}

/// Success payload only. A matching request ID correlates bytes on an
/// independently authorized connection; it is not an identity, a receipt,
/// or proof that a result survived restart. Errors are not encoded here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckedAddReply {
    pub request_id: NonZeroU64,
    pub value: u64,
}

impl CheckedAddReply {
    pub fn encode(self) -> [u8; CHECKED_ADD_REPLY_BYTES] {
        let mut bytes = [0; CHECKED_ADD_REPLY_BYTES];
        bytes[..8].copy_from_slice(&CHECKED_ADD_REPLY);
        bytes[8..16].copy_from_slice(&self.request_id.get().to_be_bytes());
        bytes[16..].copy_from_slice(&self.value.to_be_bytes());
        bytes
    }

    /// Accept exactly one complete reply for the expected request. Callers
    /// must still verify the connection and its custody independently.
    pub fn decode(input: &[u8], expected: NonZeroU64) -> Result<Self, HostReplyError> {
        let bytes = <&[u8; CHECKED_ADD_REPLY_BYTES]>::try_from(input)
            .map_err(|_| HostReplyError::Length)?;
        if bytes[..8] != CHECKED_ADD_REPLY {
            return Err(HostReplyError::Unsupported);
        }
        if bytes[8..16] != expected.get().to_be_bytes() {
            return Err(HostReplyError::WrongRequest);
        }
        Ok(Self {
            request_id: expected,
            value: u64::from_be_bytes(bytes[16..].try_into().expect("fixed eight-byte result")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_is_bounded_and_correlated_to_the_expected_request() {
        let id = NonZeroU64::new(0x0102030405060708).unwrap();
        let reply = CheckedAddReply {
            request_id: id,
            value: u64::MAX,
        };
        let mut bytes = reply.encode();
        assert_eq!(&bytes[..16], b"MHRES001\x01\x02\x03\x04\x05\x06\x07\x08");
        assert_eq!(&bytes[16..], &[255; 8]);
        assert_eq!(CheckedAddReply::decode(&bytes, id), Ok(reply));
        assert_eq!(
            CheckedAddReply::decode(&bytes, NonZeroU64::MIN),
            Err(HostReplyError::WrongRequest)
        );
        for length in 0..CHECKED_ADD_REPLY_BYTES {
            assert_eq!(
                CheckedAddReply::decode(&bytes[..length], id),
                Err(HostReplyError::Length)
            );
        }
        assert_eq!(
            CheckedAddReply::decode(&[0; CHECKED_ADD_REPLY_BYTES + 1], id),
            Err(HostReplyError::Length)
        );
        bytes[8..16].fill(0);
        assert_eq!(
            CheckedAddReply::decode(&bytes, id),
            Err(HostReplyError::WrongRequest)
        );
        bytes[7] = b'2';
        assert_eq!(
            CheckedAddReply::decode(&bytes, id),
            Err(HostReplyError::Unsupported)
        );
    }

    #[test]
    fn exact_payload_round_trips_with_stable_byte_order() {
        let request = CheckedAddRequest {
            request_id: NonZeroU64::new(0x0102030405060708).unwrap(),
            operands: CheckedAdd {
                left: 0,
                right: u64::MAX,
            },
        };
        let bytes = request.encode();
        assert_eq!(&bytes[..8], b"MHADD001");
        assert_eq!(&bytes[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(CheckedAddRequest::decode(&bytes), Ok(request));
    }

    #[test]
    fn rejects_truncation_trailing_bytes_unknown_tag_and_zero_id() {
        let mut bytes = CheckedAddRequest {
            request_id: NonZeroU64::MIN,
            operands: CheckedAdd { left: 6, right: 40 },
        }
        .encode();
        for length in 0..CHECKED_ADD_REQUEST_BYTES {
            assert_eq!(
                CheckedAddRequest::decode(&bytes[..length]),
                Err(HostRequestError::Length)
            );
        }
        assert_eq!(
            CheckedAddRequest::decode(&[0; CHECKED_ADD_REQUEST_BYTES + 1]),
            Err(HostRequestError::Length)
        );
        bytes[7] = b'2';
        assert_eq!(
            CheckedAddRequest::decode(&bytes),
            Err(HostRequestError::Unsupported)
        );
        bytes[7] = b'1';
        bytes[8..16].fill(0);
        assert_eq!(
            CheckedAddRequest::decode(&bytes),
            Err(HostRequestError::InvalidRequestId)
        );
    }
}
