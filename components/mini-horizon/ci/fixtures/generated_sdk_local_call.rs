// Included only in disposable generated test apps, not the shipped template.
use mini_horizon_v2::{
    host_request::{
        linux_client::{send_checked_add, PendingCheckedAdd, PilotClientError},
        CheckedAddRequest,
    },
    native_host::connected_peer::ExpectedPeer,
    tasks::CheckedAdd,
};
use std::{num::NonZeroU64, os::unix::net::UnixStream, time::Instant};

pub fn submit(
    stream: UnixStream,
    host: ExpectedPeer,
    id: NonZeroU64,
    operands: CheckedAdd,
    deadline: Instant,
) -> Result<PendingCheckedAdd, PilotClientError> {
    send_checked_add(
        stream,
        host,
        CheckedAddRequest {
            request_id: id,
            operands,
        },
        deadline,
    )
}
