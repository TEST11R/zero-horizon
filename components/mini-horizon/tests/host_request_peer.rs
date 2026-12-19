#![cfg(target_os = "linux")]

use mini_horizon_v2::{
    host_request::{
        CheckedAddRequest, HostRequestError,
        linux_peer::{PilotReceiveError, receive_pilot_request},
    },
    native_host::connected_peer::{ExpectedPeer, PeerError},
    tasks::CheckedAdd,
};
use rustix::process::{getegid, geteuid};
use std::{
    io::Write,
    net::Shutdown,
    num::{NonZeroU32, NonZeroU64},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

fn current_peer() -> Option<ExpectedPeer> {
    Some(ExpectedPeer {
        pid: NonZeroU32::new(std::process::id()).unwrap(),
        uid: NonZeroU32::new(geteuid().as_raw())?,
        gid: NonZeroU32::new(getegid().as_raw())?,
    })
}

const REQUEST: CheckedAddRequest = CheckedAddRequest {
    request_id: NonZeroU64::MIN,
    operands: CheckedAdd { left: 6, right: 40 },
};

fn with_eof(pin: ExpectedPeer, bytes: &[u8]) -> Result<CheckedAddRequest, PilotReceiveError> {
    let (receiver, mut sender) = UnixStream::pair().unwrap();
    sender.write_all(bytes).unwrap();
    sender.shutdown(Shutdown::Write).unwrap();
    receive_pilot_request(receiver, pin, Instant::now() + Duration::from_secs(2))
}

#[test]
fn exact_existing_request_arrives_over_a_supervised_local_stream() {
    let Some(pin) = current_peer() else { return };
    assert_eq!(with_eof(pin, &REQUEST.encode()), Ok(REQUEST));
}

#[test]
fn mismatched_peer_cannot_deliver_even_a_canonical_request() {
    let Some(mut pin) = current_peer() else {
        return;
    };
    pin.uid = NonZeroU32::new(if pin.uid.get() == 1 { 2 } else { 1 }).unwrap();
    assert_eq!(
        with_eof(pin, &REQUEST.encode()),
        Err(PilotReceiveError::Peer(PeerError::Mismatch))
    );
}

#[test]
fn wrong_length_or_tag_does_not_decode_a_prefix() {
    let Some(pin) = current_peer() else { return };
    let mut bytes = REQUEST.encode().to_vec();
    assert_eq!(
        with_eof(pin, &bytes[..31]),
        Err(PilotReceiveError::Payload(HostRequestError::Length))
    );
    bytes.push(0);
    assert_eq!(
        with_eof(pin, &bytes),
        Err(PilotReceiveError::Payload(HostRequestError::Length))
    );
    bytes.pop();
    bytes[0] = 0;
    assert_eq!(
        with_eof(pin, &bytes),
        Err(PilotReceiveError::Payload(HostRequestError::Unsupported))
    );
}

#[test]
fn no_eof_by_the_independent_deadline_is_not_a_request() {
    let Some(pin) = current_peer() else { return };
    let (receiver, mut sender) = UnixStream::pair().unwrap();
    sender.write_all(&REQUEST.encode()).unwrap();
    assert_eq!(
        receive_pilot_request(receiver, pin, Instant::now() + Duration::from_millis(35)),
        Err(PilotReceiveError::Deadline)
    );
}
