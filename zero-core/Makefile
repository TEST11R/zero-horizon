CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=c11 -D_GNU_SOURCE
LDFLAGS ?= -ldl
BIN := bin

.PHONY: all test test-portable test-auth-lab test-nonce-claim-recovery test-nonce-key-state-recovery test-nonce-fresh-claim-recovery test-volume-integrity check-bpf-command-custody clean

all: check-bpf-command-custody $(BIN)/arcum-gate $(BIN)/arcum-broker $(BIN)/arcum-broker-test $(BIN)/arcum-owner $(BIN)/arcum-redteam $(BIN)/arcum-paths $(BIN)/arcum-seal-try $(BIN)/arcum-guest-boot $(BIN)/arcum-bpf-freeze $(BIN)/arcum-bpf-mutator $(BIN)/arcum-rpc-policy-test $(BIN)/arcum-owner-channel-test $(BIN)/arcum-channel-frame-test $(BIN)/arcum-owner-auth-test $(BIN)/arcum-handshake-simulation $(BIN)/arcum-channel-socket-test $(BIN)/arcum-secure-handshake-test $(BIN)/arcum-owner-key-lease-test $(BIN)/arcum-broker-identity-test $(BIN)/arcum-enrolled-handshake-test $(BIN)/arcum-handshake-mitm-test $(BIN)/arcum-owner-auth-cli-test $(BIN)/arcum-landlock-path-test $(BIN)/arcum-landlock-layout-test $(BIN)/arcum-volume-index-integrity-test $(BIN)/arcum-owner-reply-test $(BIN)/arcum-apparmor-label-test $(BIN)/arcum-rpc-budget-test $(BIN)/arcum-nonce-journal-test $(BIN)/arcum-nonce-journal-fault-test $(BIN)/arcum-rpc-reply-test $(BIN)/arcum-volume-write-progress-test $(BIN)/arcum-stream-send-test $(BIN)/arcum-owner-object-reply-test $(BIN)/arcum-link-detach-guest $(BIN)/arcum-owner-object-file-test $(BIN)/arcum-owner-file-fsync-test $(BIN)/arcum-owner-keyfile-test $(BIN)/arcum-owner-keygen-file-test $(BIN)/arcum-read-file-limit-test $(BIN)/arcum-owner-key-mutation-test $(BIN)/arcum-owner-key-race-test $(BIN)/arcum-read-file-property-test $(BIN)/arcum-owner-key-dirfd-race-test $(BIN)/arcum-owner-key-path-canonical-test $(BIN)/arcum-owner-key-fd-leak-test $(BIN)/arcum-util-primitive-boundary-test $(BIN)/arcum-rpc-legacy-framing-test $(BIN)/arcum-rpc-real-socket-test $(BIN)/arcum-link-lifetime-guest $(BIN)/arcum-link-pin-unpin-guest $(BIN)/arcum-link-retain-guest $(BIN)/arcum-bpf-command-policy-guest $(BIN)/arcum-guest-visibility-test $(BIN)/arcum-observer-exec-fd-t119-test

$(BIN)/arcum-nonce-journal-fault-test: tests/nonce-journal-fault-test.c src/nonce_journal.c src/nonce_journal.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/nonce-journal-fault-test.c src/nonce_journal.c -Wl,--wrap=fsync -Wl,--wrap=write

$(BIN)/arcum-nonce-journal-test: tests/nonce-journal-test.c src/nonce_journal.c src/nonce_journal.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/nonce-journal-test.c src/nonce_journal.c

$(BIN)/arcum-stream-send-test: tests/stream-send-test.c src/stream_io.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/stream-send-test.c src/stream_io.c -Wl,--wrap=send

# T-092–T-093 legacy Unix RPC send progress and strict counted wire boundaries.
# T-095 real Unix socket status request/response integration, no mock syscalls.
$(BIN)/arcum-rpc-real-socket-test: tests/rpc-real-socket-test.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -ffunction-sections -fdata-sections -o $@ tests/rpc-real-socket-test.c src/util.c -Wl,--gc-sections

$(BIN)/arcum-rpc-legacy-framing-test: tests/rpc-legacy-framing-test.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -ffunction-sections -fdata-sections -o $@ tests/rpc-legacy-framing-test.c src/util.c -Wl,--gc-sections -Wl,--wrap=connect -Wl,--wrap=send -Wl,--wrap=recv -Wl,--wrap=__recv_chk

$(BIN)/arcum-rpc-reply-test: tests/rpc-reply-test.c src/rpc_reply.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/rpc-reply-test.c src/rpc_reply.c

$(BIN)/arcum-rpc-budget-test: tests/rpc-budget-test.c src/rpc_budget.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/rpc-budget-test.c src/rpc_budget.c

# Build only the actual static write_full() and its mock tests; discard
# unrelated volume crypto entrypoints with ELF section GC.
# T-089–T-091: crypto utility bounds, no-progress RNG and decoder zero-on-failure.
$(BIN)/arcum-util-primitive-boundary-test: tests/util-primitive-boundary-test.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -ffunction-sections -fdata-sections -o $@ tests/util-primitive-boundary-test.c src/util.c -Wl,--gc-sections -Wl,--wrap=syscall

$(BIN)/arcum-read-file-limit-test: tests/read-file-limit-test.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -ffunction-sections -fdata-sections -o $@ tests/read-file-limit-test.c src/util.c -Wl,--gc-sections

$(BIN)/arcum-volume-write-progress-test: tests/volume-write-progress-test.c src/volume.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -ffunction-sections -fdata-sections -o $@ tests/volume-write-progress-test.c -Wl,--gc-sections

$(BIN)/arcum-volume-index-integrity-test: tests/volume-index-integrity-test.c src/volume.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/volume-index-integrity-test.c src/volume.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-landlock-layout-test: tests/landlock-layout-test.c src/landlock.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/landlock-layout-test.c src/landlock.c

$(BIN)/arcum-landlock-path-test: tests/landlock-path-test.c src/landlock.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/landlock-path-test.c src/landlock.c

$(BIN)/arcum-apparmor-label-test: tests/apparmor-label-test.c src/apparmor.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/apparmor-label-test.c src/apparmor.c

# Directly compile the exact production owner output implementation.
$(BIN)/arcum-owner-object-file-test: tests/owner-object-file-test.c src/owner_file.c src/owner_file.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-object-file-test.c src/owner_file.c

$(BIN)/arcum-owner-keygen-file-test: tests/owner-keygen-file-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-keygen-file-test.c src/owner_keyfile.c -Wl,--wrap=fsync -Wl,--wrap=close

# Deterministic 2011-case canonical encoding mutation regression.
# T-083: concurrent O_EXCL identity creation (one winner across 12 child writers).
$(BIN)/arcum-owner-key-race-test: tests/owner-key-race-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-key-race-test.c src/owner_keyfile.c

# T-084: real util.c, bounded input inclusive max across 32835 cases.
$(BIN)/arcum-read-file-property-test: tests/read-file-property-test.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -ffunction-sections -fdata-sections -o $@ tests/read-file-property-test.c src/util.c -Wl,--gc-sections

# T-086: deterministic directory substitution during READ/WRITE (real production module).
$(BIN)/arcum-owner-key-dirfd-race-test: tests/owner-key-dirfd-race-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-key-dirfd-race-test.c src/owner_keyfile.c -Wl,--wrap=openat

# T-087: reject parent escapes without breaking ./ relative paths.
$(BIN)/arcum-owner-key-path-canonical-test: tests/owner-key-path-canonical-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-key-path-canonical-test.c src/owner_keyfile.c

# T-088: repeated error/success paths under low file descriptor limit.
$(BIN)/arcum-owner-key-fd-leak-test: tests/owner-key-fd-leak-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-key-fd-leak-test.c src/owner_keyfile.c

$(BIN)/arcum-owner-key-mutation-test: tests/owner-key-mutation-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-key-mutation-test.c src/owner_keyfile.c

$(BIN)/arcum-owner-keyfile-test: tests/owner-keyfile-test.c src/owner_keyfile.c src/owner_keyfile.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-keyfile-test.c src/owner_keyfile.c -Wl,--wrap=close

$(BIN)/arcum-owner-file-fsync-test: tests/owner-file-fsync-test.c src/owner_file.c src/owner_file.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-file-fsync-test.c src/owner_file.c -Wl,--wrap=fsync

$(BIN)/arcum-owner-object-reply-test: tests/owner-object-reply-test.c src/owner_object_reply.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-object-reply-test.c src/owner_object_reply.c

$(BIN)/arcum-owner-reply-test: tests/owner-reply-test.c src/owner_reply.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-reply-test.c src/owner_reply.c

$(BIN)/arcum-owner-auth-cli-test: tests/owner-auth-cli-test.c src/owner_auth_client.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-auth-cli-test.c src/owner_auth_client.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-handshake-mitm-test: tests/handshake-mitm-test.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/handshake-mitm-test.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-enrolled-handshake-test: tests/enrolled-handshake-test.c src/broker_identity.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/enrolled-handshake-test.c src/broker_identity.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-broker-identity-test: tests/broker-identity-test.c src/broker_identity.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/broker-identity-test.c src/broker_identity.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-secure-handshake-test: tests/secure-handshake-test.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/secure-handshake-test.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-channel-guardian-watchdog-test: tests/channel-guardian-watchdog-test.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/channel-guardian-watchdog-test.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

.PHONY: test-channel-guardian-watchdog
all: $(BIN)/arcum-channel-guardian-watchdog-test
test-portable: test-channel-guardian-watchdog
test-channel-guardian-watchdog: $(BIN)/arcum-channel-guardian-watchdog-test
	$(BIN)/arcum-channel-guardian-watchdog-test

$(BIN)/arcum-channel-socket-test: tests/channel-socket-test.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/channel-socket-test.c src/channel_socket.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-handshake-simulation: tests/handshake-simulation.c src/owner_channel.c src/owner_auth.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/handshake-simulation.c src/owner_channel.c src/owner_auth.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-owner-auth-test: tests/owner-auth-test.c src/owner_auth.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-auth-test.c src/owner_auth.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-channel-frame-test: tests/channel-frame-test.c src/channel_frame.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/channel-frame-test.c src/channel_frame.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-owner-channel-test: tests/owner-channel-test.c src/owner_channel.c src/crypto.c src/util.c src/aead.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-channel-test.c src/owner_channel.c src/crypto.c src/util.c src/aead.c $(LDFLAGS)

$(BIN)/arcum-rpc-policy-test: tests/rpc-policy-test.c src/rpc_policy.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/rpc-policy-test.c src/rpc_policy.c

$(BIN)/arcum-bpf-mutator: tests/bpf-mutator-regression.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ tests/bpf-mutator-regression.c

$(BIN)/arcum-bpf-freeze: tests/bpf-map-freeze.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ tests/bpf-map-freeze.c

# T-099 DESTRUCTIVE: pin exact test-owned BPF LSM links, close owner FDs,
# then remove pins from a separate guest-root process. Build-only; NEVER
# execute this target from make test or make test-portable on a real host.
$(BIN)/arcum-link-pin-unpin-guest: tests/guest-bpf-link-pin-unpin.c src/seal.c src/measured_exec.c src/measured_exec.h src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -DARCUM_LINK_TESTING -static -o $@ tests/guest-bpf-link-pin-unpin.c src/seal.c src/measured_exec.c src/util.c

# T-098 DESTRUCTIVE: test own LSM link lifetime only as PID 1 of a
# throwaway guest booted with arcum.link_lifetime_disposable=1.
# NEVER execute as part of make test/test-portable on a real host.
$(BIN)/arcum-link-lifetime-guest: tests/guest-bpf-link-lifetime.c src/seal.c src/measured_exec.c src/measured_exec.h src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -DARCUM_LINK_TESTING -static -o $@ tests/guest-bpf-link-lifetime.c src/seal.c src/measured_exec.c src/util.c

# T-112 DESTRUCTIVE: unlink, mount-over, umount and BPF_LINK_DETACH against
# pins this process just created. PID 1 of a disposable guest only.
$(BIN)/arcum-link-retain-guest: tests/guest-bpf-link-retain.c src/seal.c src/measured_exec.c src/measured_exec.h src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -DARCUM_LINK_TESTING -static -o $@ tests/guest-bpf-link-retain.c src/seal.c src/measured_exec.c src/util.c

$(BIN)/arcum-measured-exec-guest: tests/guest-measured-exec.c src/seal.c src/measured_exec.c src/measured_exec.h src/seccomp.c src/util.c src/arcum.h src/admission_owner.c src/admission_owner.h ../integration/zero-process-lifecycle/include/zp_kernel_admission_rpc.h ../integration/zero-process-lifecycle/include/zp_lifecycle.h | $(BIN)
	$(CC) $(CFLAGS) -DARCUM_LINK_TESTING -static -pthread -Isrc -o $@ tests/guest-measured-exec.c src/seal.c src/measured_exec.c src/seccomp.c src/util.c src/admission_owner.c

$(BIN)/exec-verity-target: tests/exec-verity-target.S | $(BIN)
	$(CC) -nostdlib -static -Wl,-e,_start -Wl,--build-id=none -o $@ $<

$(BIN)/exec-supervisor-provider-target: tests/exec-supervisor-provider-target.S | $(BIN)
	$(CC) -nostdlib -static -Wl,-e,_start -Wl,--build-id=none -o $@ $<

$(BIN)/arcum-bpf-command-policy-guest: tests/guest-bpf-command-policy.c src/seal.c src/measured_exec.c src/measured_exec.h src/seccomp.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -DARCUM_LINK_TESTING -static -pthread -o $@ tests/guest-bpf-command-policy.c src/seal.c src/measured_exec.c src/seccomp.c src/util.c

# DESTRUCTIVE: execution only as PID 1 of a disposable separate guest.
# Do not add to make test or portable suite; building it is harmless.
$(BIN)/arcum-link-detach-guest: tests/guest-bpf-link-detach.c src/seal.c src/measured_exec.c src/measured_exec.h src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -DARCUM_LINK_TESTING -static -o $@ tests/guest-bpf-link-detach.c src/seal.c src/measured_exec.c src/util.c

$(BIN)/arcum-seal-try: src/seal_try.c src/seal.c src/measured_exec.c src/measured_exec.h src/util.c | $(BIN)
	$(CC) $(CFLAGS) -DARCUM_LINK_TESTING -static -o $@ src/seal_try.c src/seal.c src/measured_exec.c src/util.c

# T-107: source-linked read-only /proc visibility helpers, never invoke PID-1 boot.
# T-119: safe native real-process close_range + clean exec positive/negative controls.
# This does not invoke Arcum's destructive LSM guest boot.
$(BIN)/arcum-observer-exec-fd-t119-test: tests/observer-exec-fd-t119.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ tests/observer-exec-fd-t119.c

$(BIN)/arcum-guest-visibility-test: tests/guest-visibility-test.c src/guest_boot.c | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/guest-visibility-test.c

$(BIN)/arcum-guest-boot: src/guest_boot.c | $(BIN)
	$(CC) $(CFLAGS) -static -o $@ src/guest_boot.c

$(BIN):
	mkdir -p $(BIN)

$(BIN)/arcum-gate: src/gate_main.c src/probe.c src/util.c src/seal.c src/measured_exec.c src/measured_exec.h | $(BIN)
	$(CC) $(CFLAGS) -o $@ src/gate_main.c src/probe.c src/util.c src/seal.c src/measured_exec.c

$(BIN)/arcum-owner-key-lease-test: tests/owner-key-lease-test.c src/owner_key_lease.c src/owner_key_lease.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/owner-key-lease-test.c src/owner_key_lease.c

.PHONY: test-owner-key-lease
all: $(BIN)/arcum-owner-key-lease-test
test-portable: test-owner-key-lease
test-owner-key-lease: $(BIN)/arcum-owner-key-lease-test
	$(BIN)/arcum-owner-key-lease-test

$(BIN)/arcum-broker: src/broker.c src/nonce_journal.c src/nonce_journal.h src/stream_io.c src/rpc_reply.c src/rpc_budget.c src/rpc_policy.c src/volume.c src/crypto.c src/aead.c src/util.c src/probe.c src/seccomp.c src/seal.c src/measured_exec.c src/measured_exec.h src/exec_manifest.c src/exec_manifest.h src/landlock.c src/apparmor.c src/broker_identity.c src/secure_handshake.c src/supervisor_lease.c src/owner_key_lease.c src/owner_key_lease.h src/seal_recovery.c src/seal_recovery.h src/secretmem_layout.c src/secretmem_layout.h src/owner_channel.c src/owner_auth.c src/supervisor_lease.h src/channel_socket.c src/channel_frame.c src/admission_owner.c src/admission_owner.h src/supervisor_dispatch.c src/supervisor_dispatch.h ../integration/zero-process-lifecycle/src/zp_kernel_admission_rpc.c ../integration/zero-process-lifecycle/src/zp_lifecycle.c ../integration/zero-process-lifecycle/include/zp_kernel_admission_rpc.h ../integration/zero-process-lifecycle/include/zp_lifecycle.h | $(BIN)
	$(CC) $(CFLAGS) -static -I../integration/zero-process-lifecycle/include -o $@ src/broker.c src/nonce_journal.c src/stream_io.c src/rpc_reply.c src/rpc_budget.c src/rpc_policy.c src/volume.c src/crypto.c src/aead.c src/util.c src/probe.c src/seccomp.c src/seal.c src/measured_exec.c src/exec_manifest.c src/landlock.c src/apparmor.c src/broker_identity.c src/secure_handshake.c src/supervisor_lease.c src/owner_key_lease.c src/seal_recovery.c src/secretmem_layout.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/admission_owner.c src/supervisor_dispatch.c ../integration/zero-process-lifecycle/src/zp_kernel_admission_rpc.c ../integration/zero-process-lifecycle/src/zp_lifecycle.c $(LDFLAGS)

$(BIN)/arcum-broker-test: src/broker.c src/nonce_journal.c src/nonce_journal.h src/stream_io.c src/rpc_reply.c src/rpc_budget.c src/rpc_policy.c src/volume.c src/crypto.c src/aead.c src/util.c src/probe.c src/seccomp.c src/seal.c src/measured_exec.c src/measured_exec.h src/exec_manifest.c src/exec_manifest.h src/landlock.c src/apparmor.c src/broker_identity.c src/secure_handshake.c src/supervisor_lease.c src/owner_key_lease.c src/owner_key_lease.h src/seal_recovery.c src/seal_recovery.h src/secretmem_layout.c src/secretmem_layout.h src/owner_channel.c src/owner_auth.c src/supervisor_lease.h src/channel_socket.c src/channel_frame.c src/admission_owner.c src/admission_owner.h src/supervisor_dispatch.c src/supervisor_dispatch.h ../integration/zero-process-lifecycle/src/zp_kernel_admission_rpc.c ../integration/zero-process-lifecycle/src/zp_lifecycle.c ../integration/zero-process-lifecycle/include/zp_kernel_admission_rpc.h ../integration/zero-process-lifecycle/include/zp_lifecycle.h | $(BIN)
	$(CC) $(CFLAGS) -DARCUM_TEST_HOOKS -static -I../integration/zero-process-lifecycle/include -o $@ src/broker.c src/nonce_journal.c src/stream_io.c src/rpc_reply.c src/rpc_budget.c src/rpc_policy.c src/volume.c src/crypto.c src/aead.c src/util.c src/probe.c src/seccomp.c src/seal.c src/measured_exec.c src/exec_manifest.c src/landlock.c src/apparmor.c src/broker_identity.c src/secure_handshake.c src/supervisor_lease.c src/owner_key_lease.c src/seal_recovery.c src/secretmem_layout.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c src/admission_owner.c src/supervisor_dispatch.c ../integration/zero-process-lifecycle/src/zp_kernel_admission_rpc.c ../integration/zero-process-lifecycle/src/zp_lifecycle.c $(LDFLAGS)

$(BIN)/arcum-owner: src/owner.c src/volume.c src/crypto.c src/aead.c src/util.c src/seal.c src/measured_exec.c src/measured_exec.h src/exec_manifest.c src/exec_manifest.h src/owner_keyfile.c src/owner_keyfile.h src/owner_file.c src/owner_file.h src/owner_object_reply.c src/rpc_budget.c src/owner_reply.c src/owner_auth_client.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/supervisor_lease.h src/channel_socket.c src/channel_frame.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ src/owner.c src/volume.c src/crypto.c src/aead.c src/util.c src/seal.c src/measured_exec.c src/exec_manifest.c src/owner_keyfile.c src/owner_file.c src/owner_object_reply.c src/rpc_budget.c src/owner_reply.c src/owner_auth_client.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c $(LDFLAGS)

$(BIN)/arcum-owner-e2e-test: src/owner.c src/volume.c src/crypto.c src/aead.c src/util.c src/seal.c src/measured_exec.c src/measured_exec.h src/exec_manifest.c src/exec_manifest.h src/owner_keyfile.c src/owner_keyfile.h src/owner_file.c src/owner_file.h src/owner_object_reply.c src/rpc_budget.c src/owner_reply.c src/owner_auth_client.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/supervisor_lease.h src/channel_socket.c src/channel_frame.c | $(BIN)
	$(CC) $(CFLAGS) -DARCUM_TEST_HOOKS -o $@ src/owner.c src/volume.c src/crypto.c src/aead.c src/util.c src/seal.c src/measured_exec.c src/exec_manifest.c src/owner_keyfile.c src/owner_file.c src/owner_object_reply.c src/rpc_budget.c src/owner_reply.c src/owner_auth_client.c src/secure_handshake.c src/supervisor_lease.c src/owner_channel.c src/owner_auth.c src/channel_socket.c src/channel_frame.c $(LDFLAGS)

$(BIN)/arcum-redteam: src/redteam.c src/volume.c src/crypto.c src/aead.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ src/redteam.c src/volume.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

$(BIN)/arcum-paths: src/paths.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ src/paths.c

# No KVM, BPF LSM, AppArmor, bpffs, or root required.
# Run these fast regressions before privileged/hardware-dependent tests.
check-bpf-command-custody:
	python3 scripts/check-bpf-command-custody.py

test-portable: check-bpf-command-custody $(BIN)/arcum-rpc-policy-test $(BIN)/arcum-owner-channel-test $(BIN)/arcum-owner-auth-test $(BIN)/arcum-channel-frame-test $(BIN)/arcum-handshake-simulation $(BIN)/arcum-channel-socket-test $(BIN)/arcum-secure-handshake-test $(BIN)/arcum-handshake-mitm-test $(BIN)/arcum-owner-auth-cli-test $(BIN)/arcum-landlock-layout-test $(BIN)/arcum-owner-reply-test $(BIN)/arcum-apparmor-label-test $(BIN)/arcum-rpc-budget-test $(BIN)/arcum-nonce-journal-test $(BIN)/arcum-nonce-journal-fault-test $(BIN)/arcum-rpc-reply-test $(BIN)/arcum-volume-write-progress-test $(BIN)/arcum-stream-send-test $(BIN)/arcum-owner-object-reply-test $(BIN)/arcum-owner-object-file-test $(BIN)/arcum-owner-file-fsync-test $(BIN)/arcum-owner-keyfile-test $(BIN)/arcum-owner-keygen-file-test $(BIN)/arcum-read-file-limit-test $(BIN)/arcum-owner-key-mutation-test $(BIN)/arcum-owner-key-race-test $(BIN)/arcum-read-file-property-test $(BIN)/arcum-owner-key-dirfd-race-test $(BIN)/arcum-owner-key-path-canonical-test $(BIN)/arcum-owner-key-fd-leak-test $(BIN)/arcum-util-primitive-boundary-test $(BIN)/arcum-rpc-legacy-framing-test $(BIN)/arcum-rpc-real-socket-test $(BIN)/arcum-guest-visibility-test $(BIN)/arcum-observer-exec-fd-t119-test
	$(BIN)/arcum-rpc-policy-test
	$(BIN)/arcum-owner-channel-test
	$(BIN)/arcum-owner-auth-test
	$(BIN)/arcum-channel-frame-test
	$(BIN)/arcum-handshake-simulation
	$(BIN)/arcum-channel-socket-test
	$(BIN)/arcum-secure-handshake-test
	$(BIN)/arcum-handshake-mitm-test
	$(BIN)/arcum-owner-auth-cli-test
	$(BIN)/arcum-owner-reply-test
	$(BIN)/arcum-owner-object-reply-test
	$(BIN)/arcum-owner-object-file-test
	$(BIN)/arcum-owner-file-fsync-test
	$(BIN)/arcum-owner-keyfile-test
	$(BIN)/arcum-owner-key-mutation-test
	$(BIN)/arcum-owner-key-dirfd-race-test
	$(BIN)/arcum-owner-key-path-canonical-test
	$(BIN)/arcum-owner-key-fd-leak-test
	$(BIN)/arcum-owner-key-race-test
	$(BIN)/arcum-read-file-property-test
	$(BIN)/arcum-owner-keygen-file-test
	python3 tests/verify-link-t073-test.py
	python3 tests/verify-link-lifetime-t098-test.py
	python3 tests/verify-link-pin-t099-test.py
	bash tests/disposable-link-runner-test.sh
	bash tests/disposable-link-batch-test.sh
	python3 tests/verify-owner-custody-t100-test.py
	$(BIN)/arcum-guest-visibility-test
	python3 tests/verify-guest-visibility-t107-test.py
	python3 tests/verify-bpf-visibility-t108-test.py
	python3 tests/verify-known-pins-t116-test.py
	python3 tests/verify-root-discovery-t117-test.py
	$(BIN)/arcum-observer-exec-fd-t119-test
	python3 tests/verify-eight-links-t113-test.py
	bash tests/owner-remote-object-test.sh
	python3 tests/verify-guest-t071-test.py
	$(BIN)/arcum-apparmor-label-test
	$(BIN)/arcum-rpc-budget-test
	$(BIN)/arcum-rpc-reply-test
	$(BIN)/arcum-stream-send-test
	$(BIN)/arcum-volume-write-progress-test
	$(BIN)/arcum-read-file-limit-test
	$(BIN)/arcum-util-primitive-boundary-test
	$(BIN)/arcum-rpc-legacy-framing-test
	$(BIN)/arcum-rpc-real-socket-test
	$(BIN)/arcum-nonce-journal-test
	$(BIN)/arcum-nonce-journal-fault-test
	bash tests/owner-remote-unlock-test.sh
	$(BIN)/arcum-landlock-layout-test

# Isolated encrypted-volume index authentication regression. This uses
# the actual Arcum storage and AES-GCM implementation, which requires
# memfd_secret; exit 77 means the kernel feature is unavailable.
test-volume-integrity: $(BIN)/arcum-volume-index-integrity-test
	$(BIN)/arcum-volume-index-integrity-test

# Actual arcum-broker-test and arcum-owner executables with ephemeral
# secretmem identity, no production arm or BPF privilege required.
# The shell runner returns 77 if the kernel does not expose secretmem.
test-auth-lab: $(BIN)/arcum-broker $(BIN)/arcum-broker-test $(BIN)/arcum-owner
	bash tests/run-auth-lab.sh

# CP121: durable nonce claim followed by broker process death before owner ACK.
test-nonce-claim-recovery: $(BIN)/arcum-broker-test $(BIN)/arcum-owner
	bash tests/nonce-claim-crash-recovery-test.sh

# CP122: crash after KEY_HELD status publication but before the owner ACK.
test-nonce-key-state-recovery: $(BIN)/arcum-broker-test $(BIN)/arcum-owner
	bash tests/nonce-key-state-crash-recovery-test.sh

# CP123: after rejecting an old replay, accept a fresh owner claim after restart.
test-nonce-fresh-claim-recovery: $(BIN)/arcum-broker-test $(BIN)/arcum-owner
	bash tests/nonce-fresh-claim-after-ack-loss-test.sh

# T-103: host-confidential owner-key release must be blocked absent hardware attestation.
# This tests the actual owner CLI after its normal complete link, not a stub.
test-host-confidential-gate: $(BIN)/arcum-owner
	bash tests/owner-host-confidential-gate-test.sh

test: all
	bash tests/run-tests.sh

clean:
	rm -rf $(BIN)

# Parallel ZH-032 bulk primitives (CP032 feature branches, integrated here).
$(BIN)/arcum-supervisor-lease-test: tests/supervisor-lease-test.c src/supervisor_lease.c src/supervisor_lease.h src/secretmem_layout.c src/secretmem_layout.h src/owner_auth.c src/crypto.c src/aead.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/supervisor-lease-test.c src/supervisor_lease.c src/secretmem_layout.c src/owner_auth.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

.PHONY: test-supervisor-lease
all: $(BIN)/arcum-supervisor-lease-test
test-portable: test-supervisor-lease
test-supervisor-lease: $(BIN)/arcum-supervisor-lease-test
	$(BIN)/arcum-supervisor-lease-test

$(BIN)/arcum-measured-exec-test: tests/measured-exec-test.c src/measured_exec.c src/measured_exec.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/measured-exec-test.c src/measured_exec.c

.PHONY: test-measured-exec
all: $(BIN)/arcum-measured-exec-test
test-portable: test-measured-exec
test-measured-exec: $(BIN)/arcum-measured-exec-test
	$(BIN)/arcum-measured-exec-test

$(BIN)/arcum-pidfd-liveness-test: tests/pidfd-liveness-test.c src/seal.c src/measured_exec.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -DARCUM_LINK_TESTING -Isrc -static -o $@ tests/pidfd-liveness-test.c src/seal.c src/measured_exec.c src/util.c

.PHONY: test-pidfd-liveness
all: $(BIN)/arcum-pidfd-liveness-test
test-portable: test-pidfd-liveness
test-pidfd-liveness: $(BIN)/arcum-pidfd-liveness-test
	$(BIN)/arcum-pidfd-liveness-test

$(BIN)/arcum-seal-recovery-test: tests/seal-recovery-test.c tests/lease-capability-fixture.h src/seal_recovery.c src/seal_recovery.h src/supervisor_lease.c src/supervisor_lease.h src/owner_auth.c src/crypto.c src/aead.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -Isrc -Itests -o $@ tests/seal-recovery-test.c src/seal_recovery.c src/supervisor_lease.c src/owner_auth.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

.PHONY: test-seal-recovery
all: $(BIN)/arcum-seal-recovery-test
test-portable: test-seal-recovery
test-seal-recovery: $(BIN)/arcum-seal-recovery-test
	$(BIN)/arcum-seal-recovery-test

$(BIN)/arcum-supervisor-lease-handshake-test: tests/supervisor-lease-handshake-test.c tests/lease-capability-fixture.h src/secure_handshake.c src/supervisor_lease.c src/seal_recovery.c src/owner_channel.c src/owner_auth.c src/channel_frame.c src/channel_socket.c src/crypto.c src/aead.c src/util.c src/arcum.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -pthread -o $@ tests/supervisor-lease-handshake-test.c src/secure_handshake.c src/supervisor_lease.c src/seal_recovery.c src/owner_channel.c src/owner_auth.c src/channel_frame.c src/channel_socket.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

.PHONY: test-supervisor-lease-handshake
all: $(BIN)/arcum-supervisor-lease-handshake-test
test-portable: test-supervisor-lease-handshake
test-supervisor-lease-handshake: $(BIN)/arcum-supervisor-lease-handshake-test
	$(BIN)/arcum-supervisor-lease-handshake-test


$(BIN)/arcum-secretmem-layout-test: tests/secretmem-layout-test.c src/secretmem_layout.c src/secretmem_layout.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/secretmem-layout-test.c src/secretmem_layout.c

.PHONY: test-secretmem-layout
all: $(BIN)/arcum-secretmem-layout-test
test-portable: test-secretmem-layout
test-secretmem-layout: $(BIN)/arcum-secretmem-layout-test
	$(BIN)/arcum-secretmem-layout-test

# Owner-signed executable manifests: canonical parsing and Ed25519 verification.
$(BIN)/arcum-exec-manifest-test: tests/exec-manifest-test.c src/exec_manifest.c src/exec_manifest.h src/measured_exec.c src/measured_exec.h src/crypto.c src/aead.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/exec-manifest-test.c src/exec_manifest.c src/measured_exec.c src/crypto.c src/aead.c src/util.c $(LDFLAGS)

.PHONY: test-exec-manifest
all: $(BIN)/arcum-exec-manifest-test
test-portable: test-exec-manifest
test-exec-manifest: $(BIN)/arcum-exec-manifest-test $(BIN)/arcum-owner
	$(BIN)/arcum-exec-manifest-test
	ARCUM_OWNER_BIN="$(abspath $(BIN)/arcum-owner)" sh tests/exec-manifest-cli-test.sh


$(BIN)/arcum-measured-exec-manifest-guest: tests/guest-measured-exec-manifest.c src/seal.c src/measured_exec.c src/exec_manifest.c src/crypto.c src/aead.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -Isrc -DARCUM_LINK_TESTING -static -pthread -o $@ tests/guest-measured-exec-manifest.c src/seal.c src/measured_exec.c src/exec_manifest.c src/crypto.c src/aead.c src/util.c

.PHONY: test-measured-exec-manifest-guest
all: $(BIN)/arcum-measured-exec-manifest-guest

$(BIN)/arcum-measured-exec-manifest-init: tests/guest-init-measured-exec-manifest.c | $(BIN)
	$(CC) $(CFLAGS) -static -o $@ tests/guest-init-measured-exec-manifest.c

# Guest-side fs-verity fixture setup for the production broker manifest pilot.
.PHONY: broker-manifest-guest-tools
broker-manifest-guest-tools: $(BIN)/arcum-enable-fsverity $(BIN)/exec-verity-target $(BIN)/exec-supervisor-provider-target

$(BIN)/arcum-enable-fsverity: tests/guest-enable-fsverity.c | $(BIN)
	$(CC) $(CFLAGS) -static -o $@ tests/guest-enable-fsverity.c

# Recovery journal fault-injection: short pwrite and fsync ambiguity must
# never be interpreted as a completed trusted recovery transition.
$(BIN)/arcum-seal-recovery-fault-test: tests/seal-recovery-fault-test.c tests/lease-capability-fixture.h src/seal_recovery.c src/seal_recovery.h src/supervisor_lease.c src/supervisor_lease.h src/owner_auth.c src/crypto.c src/aead.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -Isrc -Itests -o $@ tests/seal-recovery-fault-test.c src/seal_recovery.c src/supervisor_lease.c src/owner_auth.c src/crypto.c src/aead.c src/util.c $(LDFLAGS) -Wl,--wrap=pwrite -Wl,--wrap=fsync

.PHONY: test-seal-recovery-faults
all: $(BIN)/arcum-seal-recovery-fault-test
test-portable: test-seal-recovery-faults
test-seal-recovery-faults: $(BIN)/arcum-seal-recovery-fault-test
	$(BIN)/arcum-seal-recovery-fault-test

# CP056: portable close/count CAS and idempotent completion stress.
$(BIN)/arcum-task-admission-cas-test: tests/task-admission-cas-test.c | $(BIN)
	$(CC) $(CFLAGS) -pthread -o $@ tests/task-admission-cas-test.c

.PHONY: test-task-admission-cas
all: $(BIN)/arcum-task-admission-cas-test
test-portable: test-task-admission-cas
test-task-admission-cas: $(BIN)/arcum-task-admission-cas-test
	$(BIN)/arcum-task-admission-cas-test


# CP167: strict, sequenced private supervisor command protocol.
$(BIN)/arcum-supervisor-dispatch-protocol-test: tests/supervisor-dispatch-protocol-test.c src/supervisor_dispatch.c src/supervisor_dispatch.h | $(BIN)
	$(CC) $(CFLAGS) -Isrc -o $@ tests/supervisor-dispatch-protocol-test.c src/supervisor_dispatch.c

.PHONY: test-supervisor-dispatch-protocol
all: $(BIN)/arcum-supervisor-dispatch-protocol-test
test-portable: test-supervisor-dispatch-protocol
test-supervisor-dispatch-protocol: $(BIN)/arcum-supervisor-dispatch-protocol-test
	$(BIN)/arcum-supervisor-dispatch-protocol-test
