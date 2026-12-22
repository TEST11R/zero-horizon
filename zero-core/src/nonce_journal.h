/* Arcum Zero nonce journal format: one lowercase SHA-256 hex digest + LF
 * (65 bytes) per committed UNLOCK nonce. No secrets are stored here.
 * This is not a trusted anti-rollback store against privileged host root.
 */
#ifndef ARCUM_NONCE_JOURNAL_H
#define ARCUM_NONCE_JOURNAL_H
/* seen: 1 duplicate, 0 fresh/missing, -1 journal error/corruption.
 * commit: 0 only when an entire record has been written and fsynced,
 *         -1 otherwise. Malformed, symlinked and aliased journals fail.
 *
 * Each operation serializes its own file access across processes.
 * seen()+commit() is not atomic; use claim() for replay admission.
 * claim: 0 means this caller durably claimed the digest, 1 means duplicate,
 *       -1 means error or uncertain storage state. */
int arcum_nonce_journal_seen(const char *runtime, const char *digest_hex);
int arcum_nonce_journal_commit(const char *runtime, const char *digest_hex);
int arcum_nonce_journal_claim(const char *runtime, const char *digest_hex);
#endif
