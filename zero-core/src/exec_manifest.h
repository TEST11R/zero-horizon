#ifndef ARCUM_EXEC_MANIFEST_H
#define ARCUM_EXEC_MANIFEST_H

#include <stddef.h>
#include <stdint.h>
#include "measured_exec.h"

#define ARCUM_EXEC_MANIFEST_MAX_ENTRIES 32u
#define ARCUM_EXEC_MANIFEST_MAX_BYTES 32768u
#define ARCUM_EXEC_MANIFEST_PATH_MAX ARCUM_EXEC_PATH_MAX
#define ARCUM_EXEC_MANIFEST_SIGNATURE_BYTES 64u

struct arcum_exec_manifest_entry {
    char path[ARCUM_EXEC_MANIFEST_PATH_MAX + 1u];
    uint8_t digest[32];
};

struct arcum_exec_manifest {
    uint32_t version;
    size_t count;
    struct arcum_exec_manifest_entry entries[ARCUM_EXEC_MANIFEST_MAX_ENTRIES];
};

/* Canonical unsigned body:
 * arcum-zero-exec-manifest-v1\n
 * count=N\n
 * entry=<64 lowercase SHA-256 hex>:<lowercase hex absolute path>\n
 * (one entry line per count)
 *
 * The detached signature covers the exact body bytes. The signed file appends
 * exactly: signature=<128 lowercase Ed25519 signature hex>\n
 */
int arcum_exec_manifest_parse_body(const uint8_t *body, size_t body_len,
                                   struct arcum_exec_manifest *out);
int arcum_exec_manifest_verify(const uint8_t *document, size_t document_len,
                               const uint8_t owner_ed25519_pub[32],
                               struct arcum_exec_manifest *out);
/* Create an exclusive, private, owner-signed manifest by measuring each
 * already-openable SHA-256 fs-verity executable path. */
int arcum_exec_manifest_create_file(const char *output_path,
                                    const char *const *exec_paths,
                                    size_t exec_count,
                                    const uint8_t owner_ed25519_pub[32],
                                    const uint8_t owner_ed25519_priv[32]);

typedef int (*arcum_exec_manifest_enroll_fn)(int read_only_exec_fd,
                                              void *context);
/* Shared production enrollment routine. Verifies the private manifest file,
 * owner signature, current fs-verity digest for every path, then hands the
 * same open descriptor to the caller for seal enrollment. */
int arcum_exec_manifest_enroll(const char *manifest_path,
                               const uint8_t owner_ed25519_pub[32],
                               arcum_exec_manifest_enroll_fn enroll,
                               void *context,
                               size_t *registered_count);
/* As above, but also returns a sealed memfd containing the exact signed
 * document bytes consumed by this successful verification/enrollment pass.
 * Caller owns the returned descriptor. */
int arcum_exec_manifest_enroll_snapshot(
                               const char *manifest_path,
                               const uint8_t owner_ed25519_pub[32],
                               arcum_exec_manifest_enroll_fn enroll,
                               void *context,
                               int *sealed_document_fd,
                               size_t *sealed_document_size,
                               struct arcum_exec_manifest *verified_manifest,
                               size_t *registered_count);

#endif
