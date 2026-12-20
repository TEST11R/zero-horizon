use mini_horizon_v2::provider_wire::{
    HEADER_BYTES, Header, Health, Kind, MAX_BODY_BYTES, ReplyFence, WireError, decode, encode,
};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

#[test]
fn rejects_invalid_headers_and_lengths_before_body_allocation() {
    let id = NonZeroU64::MIN;
    let valid = Health::Healthy.encode_reply(id).unwrap();
    let frame = decode(&valid).unwrap();
    assert_eq!(frame.header.request_id, id);
    assert_eq!(frame.body, &[1]);
    for len in [0, HEADER_BYTES - 1, valid.len() - 1] {
        assert_eq!(decode(&valid[..len]), Err(WireError::Malformed));
    }
    let mut extra = valid.clone();
    extra.push(0);
    assert_eq!(decode(&extra), Err(WireError::Malformed));
    let mut wrong_version = valid.clone();
    wrong_version[4] = 2;
    assert_eq!(decode(&wrong_version), Err(WireError::WrongVersion));
    let mut oversize: [u8; HEADER_BYTES] = valid[..HEADER_BYTES].try_into().unwrap();
    oversize[16..20].copy_from_slice(&((MAX_BODY_BYTES + 1) as u32).to_be_bytes());
    assert_eq!(Header::parse(&oversize), Err(WireError::TooLarge));
    let mut zero_id = valid;
    zero_id[8..16].fill(0);
    assert_eq!(decode(&zero_id), Err(WireError::Malformed));
    assert_eq!(
        encode(Kind::HealthRequest, id, b"unexpected body"),
        Err(WireError::Malformed)
    );
}

#[test]
fn wrong_reply_never_consumes_current_request_or_extends_deadline() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let mut fence = ReplyFence::default();
    let first = fence.begin(now, deadline).unwrap();
    assert_eq!(fence.begin(now, deadline), Err(WireError::Busy));
    let request = encode(Kind::HealthRequest, first, &[]).unwrap();
    let reply = Health::Unhealthy.encode_reply(first).unwrap();
    assert_eq!(fence.accept(&request, now), Err(WireError::Unexpected));
    assert_eq!(fence.accept(&reply[..3], now), Err(WireError::Malformed));
    assert_eq!(fence.accept(&reply, deadline), Err(WireError::Expired));
    let second = fence
        .begin(deadline, deadline + Duration::from_secs(1))
        .unwrap();
    assert!(second > first);
    assert_eq!(fence.accept(&reply, deadline), Err(WireError::Unexpected));
    let reply2 = Health::Healthy.encode_reply(second).unwrap();
    assert_eq!(fence.accept_health(&reply2, deadline), Ok(Health::Healthy));
    assert_eq!(fence.accept(&reply2, deadline), Err(WireError::Unexpected));
}

#[test]
fn health_value_and_frame_length_cannot_be_bypassed_by_an_inert_embedding() {
    let now = Instant::now();
    let limit = now + Duration::from_secs(1);
    let mut fence = ReplyFence::default();
    let id = fence.begin(now, limit).unwrap();
    let good = Health::Unhealthy.encode_reply(id).unwrap();
    let mut malformed = good.clone();
    malformed[HEADER_BYTES] = 2;
    assert_eq!(decode(&malformed), Err(WireError::Malformed));
    assert_eq!(
        fence.accept_health(&malformed, now),
        Err(WireError::Malformed)
    );
    assert_eq!(fence.begin(now, limit), Err(WireError::Busy));
    for body in [b"".as_slice(), b"ok".as_slice(), &[2]] {
        assert_eq!(
            encode(Kind::HealthReply, id, body),
            Err(WireError::Malformed)
        );
    }
    let mut bad_length: [u8; HEADER_BYTES] = good[..HEADER_BYTES].try_into().unwrap();
    for len in [0_u32, 2] {
        bad_length[16..].copy_from_slice(&len.to_be_bytes());
        assert_eq!(Header::parse(&bad_length), Err(WireError::Malformed));
    }
    assert_eq!(fence.accept_health(&good, now), Ok(Health::Unhealthy));
    assert_eq!(fence.accept_health(&good, now), Err(WireError::Unexpected));
}
