#![cfg(target_os = "linux")]

use mini_horizon_v2::{
    host_request::{
        CHECKED_ADD_REQUEST_BYTES, CheckedAddReply, CheckedAddRequest, HostReplyError,
        HostRequestError,
        linux_client::{PilotClientError, send_checked_add},
        linux_peer::{PilotReceiveError, receive_pilot_request},
    },
    native_host::connected_peer::{ExpectedPeer, PeerError},
    tasks::CheckedAdd,
};
use rustix::process::{getegid, geteuid};
use std::{
    io::{Read, Write},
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

#[test]
fn sdk_sends_no_request_if_host_peer_differs_or_the_call_already_expired() {
    let Some(pin) = current_peer() else { return };
    let mut not_host = pin;
    not_host.pid = NonZeroU32::new(if pin.pid.get() == 1 { 2 } else { 1 }).unwrap();
    let (client, mut server) = UnixStream::pair().unwrap();
    assert!(matches!(
        send_checked_add(
            client,
            not_host,
            REQUEST,
            Instant::now() + Duration::from_secs(2)
        ),
        Err(PilotClientError::Peer(PeerError::Mismatch))
    ));
    assert_eq!(server.read(&mut [0]).unwrap(), 0);

    let (client, mut server) = UnixStream::pair().unwrap();
    assert!(matches!(
        send_checked_add(client, pin, REQUEST, Instant::now()),
        Err(PilotClientError::Deadline)
    ));
    assert_eq!(server.read(&mut [0]).unwrap(), 0);
}

#[test]
fn sdk_refuses_a_reply_for_another_request_or_a_valid_prefix_with_trailing_bytes() {
    let Some(pin) = current_peer() else { return };
    for (id, extra, expected) in [
        (
            NonZeroU64::new(2).unwrap(),
            false,
            HostReplyError::WrongRequest,
        ),
        (REQUEST.request_id, true, HostReplyError::Length),
    ] {
        let (client, mut server) = UnixStream::pair().unwrap();
        let pending = send_checked_add(
            client,
            pin,
            REQUEST,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let mut entered = [0; CHECKED_ADD_REQUEST_BYTES];
        server.read_exact(&mut entered).unwrap();
        assert_eq!(entered, REQUEST.encode());
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        server
            .write_all(
                &CheckedAddReply {
                    request_id: id,
                    value: 46,
                }
                .encode(),
            )
            .unwrap();
        if extra {
            server.write_all(&[0]).unwrap();
        }
        drop(server);
        assert_eq!(pending.receive(), Err(PilotClientError::Reply(expected)));
    }
}
