#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "seal_recovery.h"
#include "lease-capability-fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x,m) do{if(!(x)){fprintf(stderr,"FAIL seal-recovery: %s line=%d errno=%d\n",m,__LINE__,errno);return 1;}}while(0)

static uint32_t test_crc32(const uint8_t *p, size_t n) {
    uint32_t c = UINT32_C(0xffffffff);
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (unsigned j = 0; j < 8; j++)
            c = (c >> 1) ^ (UINT32_C(0xedb88320) & (uint32_t)-(int32_t)(c & 1));
    }
    return ~c;
}

static void test_put16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void test_put64(uint8_t *p, uint64_t value) {
    for (unsigned i = 0; i < 8; i++)
        p[i] = (uint8_t)(value >> (8 * i));
}

static int rewrite_valid_record(const char *dir, unsigned index,
                                size_t field_offset, const void *field,
                                size_t field_size) {
    char path[512];
    int n = snprintf(path, sizeof path, "%s/seal-recovery.log", dir);
    if (n < 0 || (size_t)n >= sizeof path || field_offset + field_size > 24) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    uint8_t record[32];
    off_t offset = (off_t)index * 32;
    size_t have = 0;
    while (have < sizeof record) {
        ssize_t got = pread(fd, record + have, sizeof record - have,
                            offset + (off_t)have);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            int saved = got == 0 ? EBADMSG : errno;
            close(fd);
            errno = saved;
            return -1;
        }
        have += (size_t)got;
    }
    memcpy(record + field_offset, field, field_size);
    uint32_t crc = test_crc32(record, 24);
    record[24] = (uint8_t)crc;
    record[25] = (uint8_t)(crc >> 8);
    record[26] = (uint8_t)(crc >> 16);
    record[27] = (uint8_t)(crc >> 24);
    have = 0;
    while (have < sizeof record) {
        ssize_t wrote = pwrite(fd, record + have, sizeof record - have,
                               offset + (off_t)have);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) {
            int saved = wrote == 0 ? EIO : errno;
            close(fd);
            errno = saved;
            return -1;
        }
        have += (size_t)wrote;
    }
    int rc = fsync(fd);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

static int remove_test_journal_dir(const char *dir) {
    char path[512];
    int n = snprintf(path, sizeof path, "%s/seal-recovery.log", dir);
    if (n < 0 || (size_t)n >= sizeof path) return -1;
    if (unlink(path) != 0 && errno != ENOENT) return -1;
    return rmdir(dir);
}


static int test_write_all(int fd, const void *data, size_t length) {
    const uint8_t *p = data;
    while (length != 0) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

static int test_read_all(int fd, void *data, size_t length) {
    uint8_t *p = data;
    while (length != 0) {
        ssize_t n = read(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

static int concurrent_generation_transition_test(void) {
    enum { CONTESTANTS = 16 };
    char dir[] = "/tmp/arcum-seal-concurrent-XXXXXX";
    pid_t children[CONTESTANTS];
    int gate[2] = {-1, -1}, results[2] = {-1, -1};
    struct arcum_seal_recovery_status status;
    if (!mkdtemp(dir) || chmod(dir, 0700) != 0) return -1;
    if (arcum_seal_recovery_begin(dir, 1) != 0 ||
        arcum_seal_recovery_mark_arming(dir, 1) != 0 ||
        arcum_seal_recovery_mark_armed(dir, 1) != 0 ||
        test_seal_recovery_complete_with_owner_lease(dir, 1) != 0 ||
        pipe(gate) != 0 || pipe(results) != 0) {
        (void)remove_test_journal_dir(dir);
        return -1;
    }
    for (int i = 0; i < CONTESTANTS; i++) {
        pid_t child = fork();
        if (child < 0) {
            for (int j = 0; j < i; j++) (void)kill(children[j], SIGKILL);
            for (int j = 0; j < i; j++) (void)waitpid(children[j], NULL, 0);
            close(gate[0]); close(gate[1]); close(results[0]); close(results[1]);
            (void)remove_test_journal_dir(dir);
            return -1;
        }
        if (child == 0) {
            close(gate[1]);
            close(results[0]);
            uint8_t token = 0;
            int rc = test_read_all(gate[0], &token, sizeof token);
            close(gate[0]);
            errno = 0;
            int begin_rc = (rc == 0 && token == 0xa5)
                ? arcum_seal_recovery_begin(dir, 2) : -1;
            int result[2] = {
                begin_rc == 0 ? 1 : 0,
                begin_rc == 0 ? 0 : errno
            };
            int write_rc = test_write_all(results[1], result, sizeof result);
            close(results[1]);
            _exit(write_rc == 0 ? 0 : 2);
        }
        children[i] = child;
    }
    close(gate[0]); gate[0] = -1;
    close(results[1]); results[1] = -1;
    uint8_t release[CONTESTANTS];
    memset(release, 0xa5, sizeof release);
    if (test_write_all(gate[1], release, sizeof release) != 0) return -1;
    close(gate[1]); gate[1] = -1;
    int winners = 0, completed = 0;
    for (int i = 0; i < CONTESTANTS; i++) {
        int result[2] = {0, 0};
        if (test_read_all(results[0], result, sizeof result) != 0) return -1;
        if (result[0] == 1 && result[1] == 0) winners++;
        else if (result[0] != 0 || result[1] != EINVAL) return -1;
        completed++;
    }
    close(results[0]); results[0] = -1;
    for (int i = 0; i < CONTESTANTS; i++) {
        int child_status = 0;
        if (waitpid(children[i], &child_status, 0) != children[i] ||
            !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
            return -1;
    }
    if (completed != CONTESTANTS || winners != 1 ||
        arcum_seal_recovery_read(dir, &status) != 0 ||
        status.state != ARCUM_RECOVERY_PREPARING ||
        status.generation != 2 || status.sequence != 5 ||
        arcum_seal_recovery_mark_arming(dir, 2) != 0 ||
        arcum_seal_recovery_mark_armed(dir, 2) != 0 ||
        arcum_seal_recovery_begin(dir, 2) == 0) {
        (void)remove_test_journal_dir(dir);
        errno = EPROTO;
        return -1;
    }
    if (remove_test_journal_dir(dir) != 0) return -1;
    return 0;
}

static int concurrent_recovery_completion_test(void) {
    enum { CONTESTANTS = 16 };
    char dir[] = "/tmp/arcum-seal-complete-race-XXXXXX";
    pid_t children[CONTESTANTS];
    int gate[2] = {-1, -1}, results[2] = {-1, -1};
    struct arcum_seal_recovery_status status;
    struct arcum_supervisor_authority authority;
    struct arcum_supervisor_lease_capability capability = {{0}};
    uint8_t owner_pub[32] = {0}, owner_priv[32] = {0};
    uint8_t broker_pub[32] = {0}, broker_priv[32] = {0};
    uint8_t signature[64] = {0};
    char measurement[65], challenge[65], owner_ephemeral[65], broker_ephemeral[65];
    char transcript[1024];
    int rc = -1;
    int authority_ready = 0;
    int child_count = 0;
    uint32_t pid = (uint32_t)getpid();
    uint64_t subject = ((uint64_t)(pid ? pid : 1u) << 32) |
                       (uint64_t)(pid ? pid : 1u);
    const uint64_t previous_generation = 1;
    const uint64_t lease_generation = 2;
    memset(measurement, 'a', 64); measurement[64] = 0;
    memset(challenge, 'b', 64); challenge[64] = 0;
    memset(owner_ephemeral, 'c', 64); owner_ephemeral[64] = 0;
    memset(broker_ephemeral, 'd', 64); broker_ephemeral[64] = 0;
    memset(transcript, 0, sizeof transcript);

    if (!mkdtemp(dir) || chmod(dir, 0700) != 0 ||
        arcum_seal_recovery_begin(dir, previous_generation) != 0 ||
        arcum_seal_recovery_mark_arming(dir, previous_generation) != 0 ||
        arcum_seal_recovery_mark_armed(dir, previous_generation) != 0 ||
        arcum_supervisor_authority_init(&authority) != 0)
        goto out;
    authority_ready = 1;
    if (arcum_supervisor_authority_restore_generation(
            &authority, previous_generation) != 0 ||
        arcum_crypto_init() != 0 ||
        arcum_ed25519_keygen(owner_pub, owner_priv) != 0 ||
        arcum_ed25519_keygen(broker_pub, broker_priv) != 0)
        goto out;
    int transcript_len = arcum_supervisor_lease_transcript(
        transcript, sizeof transcript, owner_pub, broker_pub, measurement,
        challenge, owner_ephemeral, broker_ephemeral, subject,
        lease_generation);
    if (transcript_len <= 0 ||
        arcum_ed25519_sign(owner_priv, (const uint8_t *)transcript,
                           (size_t)transcript_len, signature) != 0 ||
        arcum_supervisor_lease_grant(&authority, subject, lease_generation,
            owner_pub, broker_pub, measurement, challenge,
            owner_ephemeral, broker_ephemeral, signature) != 0 ||
        arcum_supervisor_lease_capability_issue(&authority, subject,
            lease_generation, &capability) != 0 ||
        arcum_supervisor_lease_capability_check(&capability, &authority,
            subject, lease_generation) != 0 ||
        pipe(gate) != 0 || pipe(results) != 0)
        goto out;

    for (int i = 0; i < CONTESTANTS; i++) {
        pid_t child = fork();
        if (child < 0) {
            for (int j = 0; j < i; j++)
                (void)kill(children[j], SIGKILL);
            for (int j = 0; j < i; j++)
                (void)waitpid(children[j], NULL, 0);
            child_count = 0;
            goto out;
        }
        if (child == 0) {
            close(gate[1]);
            close(results[0]);
            uint8_t token = 0;
            int read_rc = test_read_all(gate[0], &token, sizeof token);
            close(gate[0]);
            errno = 0;
            int complete_rc = (read_rc == 0 && token == 0xa5)
                ? arcum_seal_recovery_complete(dir, previous_generation,
                    &authority, subject, &capability) : -1;
            int result[2] = {
                complete_rc,
                complete_rc == 0 ? 0 : errno
            };
            int write_rc = test_write_all(results[1], result, sizeof result);
            close(results[1]);
            _exit(write_rc == 0 ? 0 : 2);
        }
        children[i] = child;
        child_count++;
    }

    close(gate[0]); gate[0] = -1;
    close(results[1]); results[1] = -1;
    uint8_t release[CONTESTANTS];
    memset(release, 0xa5, sizeof release);
    if (test_write_all(gate[1], release, sizeof release) != 0)
        goto out;
    close(gate[1]); gate[1] = -1;

    int winners = 0, losers = 0;
    for (int i = 0; i < CONTESTANTS; i++) {
        int result[2] = {0, 0};
        if (test_read_all(results[0], result, sizeof result) != 0)
            goto out;
        if (result[0] == 0) {
            winners++;
        } else if (result[0] == -1 && result[1] == EINVAL) {
            losers++;
        } else {
            errno = EPROTO;
            goto out;
        }
    }
    close(results[0]); results[0] = -1;
    for (int i = 0; i < CONTESTANTS; i++) {
        int child_status = 0;
        if (waitpid(children[i], &child_status, 0) != children[i] ||
            !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
            goto out;
    }
    child_count = 0;
    if (winners != 1 || losers != CONTESTANTS - 1 ||
        arcum_seal_recovery_read(dir, &status) != 0 ||
        status.state != ARCUM_RECOVERY_RECOVERED ||
        status.generation != previous_generation || status.sequence != 4) {
        errno = EPROTO;
        goto out;
    }
    errno = 0;
    if (arcum_seal_recovery_complete(dir, previous_generation, &authority,
            subject, &capability) != -1 || errno != EINVAL) {
        errno = EPROTO;
        goto out;
    }
    rc = 0;
out:
    if (gate[1] >= 0) { close(gate[1]); gate[1] = -1; }
    for (int i = 0; i < child_count; i++)
        (void)kill(children[i], SIGKILL);
    for (int i = 0; i < child_count; i++)
        (void)waitpid(children[i], NULL, 0);
    child_count = 0;
    if (gate[0] >= 0) close(gate[0]);
    if (results[0] >= 0) close(results[0]);
    if (results[1] >= 0) close(results[1]);
    arcum_supervisor_lease_capability_clear(&capability);
    if (authority_ready) arcum_cleanse(&authority, sizeof authority);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    arcum_cleanse(broker_priv, sizeof broker_priv);
    arcum_cleanse(signature, sizeof signature);
    arcum_cleanse(transcript, sizeof transcript);
    if (remove_test_journal_dir(dir) != 0) rc = -1;
    return rc;
}

int main(void){
    for (unsigned race = 0; race < 5; race++) {
        CHECK(concurrent_generation_transition_test() == 0,
              "16 competing process starts serialize to exactly one generation-2 transition; losers fail with EINVAL");
    }
    puts("PASS concurrent recovery start: five 16-process races each produced exactly one durable generation-2 transition; all 75 losing attempts were rejected as expected conflicts");
    for (unsigned race = 0; race < 3; race++) {
        CHECK(concurrent_recovery_completion_test() == 0,
              "16 processes sharing one valid lease capability serialize recovery completion to one RECOVERED append");
    }
    puts("PASS concurrent capability completion: three 16-process races each append exactly one RECOVERED record; every replay loses after the durable transition");
    char dir[]="/tmp/arcum-seal-recovery-XXXXXX";CHECK(mkdtemp(dir)!=NULL,"mkdtemp");CHECK(chmod(dir,0700)==0,"private mode");
    struct arcum_seal_recovery_status s;
    CHECK(arcum_seal_recovery_read(dir,&s)==0&&s.state==ARCUM_RECOVERY_IDLE&&s.sequence==0,"missing journal is idle");
    CHECK(arcum_seal_recovery_begin(dir,1)==0,"begin generation one");
    CHECK(arcum_seal_recovery_mark_arming(dir,1)==0,"mark arming");
    CHECK(arcum_seal_recovery_mark_armed(dir,1)==0,"mark armed");
    CHECK(arcum_seal_recovery_read(dir,&s)==0&&s.state==ARCUM_RECOVERY_ARMED&&s.generation==1&&s.sequence==3,"armed state persists");
    CHECK(arcum_seal_recovery_complete(dir,1,NULL,0,NULL)==-1&&errno==EACCES,"completion requires owner proof gate");
    CHECK(test_seal_recovery_complete_with_owner_lease(dir,1)==0,"complete after verified owner proof");
    CHECK(arcum_seal_recovery_begin(dir,1)==-1,"generation replay denied");
    CHECK(arcum_seal_recovery_begin(dir,2)==0,"new generation begins after recovery");
    CHECK(arcum_seal_recovery_mark_armed(dir,2)==-1,"invalid skipped transition denied");
    CHECK(arcum_seal_recovery_mark_arming(dir,2)==0,"new generation enters arming");
    CHECK(arcum_seal_recovery_mark_armed(dir,2)==0,"new generation armed");

    /* Both Guardian losses are terminal for the active generation. */
    CHECK(arcum_seal_recovery_guardians_lost(dir,2,0)==-1 && errno==EACCES,
          "dual Guardian loss requires trusted pidfd confirmation");
    CHECK(arcum_seal_recovery_guardians_lost(dir,1,1)==-1,
          "stale generation cannot record Guardian loss");
    CHECK(arcum_seal_recovery_guardians_lost(dir,2,1)==0,
          "record dual Guardian loss after ARMED");
    CHECK(arcum_seal_recovery_read(dir,&s)==0 &&
          s.state==ARCUM_RECOVERY_GUARDIAN_LOST && s.generation==2 &&
          s.sequence==8,"terminal Guardian-loss record persists");
    CHECK(test_seal_recovery_complete_with_owner_lease(dir,2)==0,
          "fresh owner proof closes terminal Guardian-loss generation");
    CHECK(arcum_seal_recovery_begin(dir,3)==0,
          "new generation starts after Guardian-loss proof");
    CHECK(arcum_seal_recovery_mark_arming(dir,3)==0 &&
          arcum_seal_recovery_mark_armed(dir,3)==0,
          "next generation follows normal transitions");

    /* A valid CRC must not make a duplicate sequence number replayable. */
    char sequence_dir[]="/tmp/arcum-seal-sequence-XXXXXX";
    CHECK(mkdtemp(sequence_dir)!=NULL,"mkdtemp sequence journal");
    CHECK(chmod(sequence_dir,0700)==0,"sequence journal private mode");
    CHECK(arcum_seal_recovery_begin(sequence_dir,1)==0,"sequence gen1 preparing");
    CHECK(arcum_seal_recovery_mark_arming(sequence_dir,1)==0,"sequence gen1 arming");
    CHECK(arcum_seal_recovery_mark_armed(sequence_dir,1)==0,"sequence gen1 armed");
    CHECK(test_seal_recovery_complete_with_owner_lease(sequence_dir,1)==0,"sequence gen1 recovered");
    CHECK(arcum_seal_recovery_begin(sequence_dir,2)==0,"sequence gen2 preparing");
    CHECK(arcum_seal_recovery_mark_arming(sequence_dir,2)==0,"sequence gen2 arming");
    CHECK(arcum_seal_recovery_mark_armed(sequence_dir,2)==0,"sequence gen2 armed");
    uint8_t duplicate_sequence[8];
    test_put64(duplicate_sequence,6);
    CHECK(rewrite_valid_record(sequence_dir,6,16,duplicate_sequence,
                               sizeof duplicate_sequence)==0,
          "forge duplicate sequence with a valid CRC");
    errno=0;
    CHECK(arcum_seal_recovery_read(sequence_dir,&s)==-1&&errno==EBADMSG,
          "valid-CRC duplicate sequence rejected");
    CHECK(remove_test_journal_dir(sequence_dir)==0,"remove sequence journal");

    /* A valid CRC cannot skip the mandatory ARMING transition. */
    char transition_dir[]="/tmp/arcum-seal-transition-XXXXXX";
    CHECK(mkdtemp(transition_dir)!=NULL,"mkdtemp transition journal");
    CHECK(chmod(transition_dir,0700)==0,"transition journal private mode");
    CHECK(arcum_seal_recovery_begin(transition_dir,1)==0,"transition gen1 preparing");
    CHECK(arcum_seal_recovery_mark_arming(transition_dir,1)==0,"transition gen1 arming");
    CHECK(arcum_seal_recovery_mark_armed(transition_dir,1)==0,"transition gen1 armed");
    uint8_t skipped_arming[2];
    test_put16(skipped_arming,ARCUM_RECOVERY_ARMED);
    CHECK(rewrite_valid_record(transition_dir,1,6,skipped_arming,
                               sizeof skipped_arming)==0,
          "forge skipped transition with a valid CRC");
    errno=0;
    CHECK(arcum_seal_recovery_read(transition_dir,&s)==-1&&errno==EBADMSG,
          "valid-CRC skipped state transition rejected");
    CHECK(remove_test_journal_dir(transition_dir)==0,"remove transition journal");

    char path[512],alias[512],outside[512];snprintf(path,sizeof path,"%s/seal-recovery.log",dir);
    snprintf(alias,sizeof alias,"%s/alias",dir);snprintf(outside,sizeof outside,"%s/outside",dir);
    int fd=open(path,O_WRONLY|O_APPEND|O_CLOEXEC);CHECK(fd>=0&&write(fd,"x",1)==1&&close(fd)==0,"append truncated tail");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"truncated record fails closed");
    CHECK(truncate(path,5*32)==0,"repair known test journal size");
    CHECK(link(path,alias)==0,"hardlink journal");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"hardlink alias rejected");
    CHECK(unlink(alias)==0,"remove alias");
    CHECK(chmod(path,0644)==0,"broaden journal mode");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"unsafe mode rejected");
    CHECK(chmod(path,0600)==0,"restore journal mode");
    CHECK(unlink(path)==0,"remove journal");
    fd=open(outside,O_CREAT|O_EXCL|O_WRONLY,0600);CHECK(fd>=0&&write(fd,"x",1)==1&&close(fd)==0,"outside file");
    CHECK(symlink(outside,path)==0,"symlink journal");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"symlink refused");
    CHECK(unlink(path)==0&&unlink(outside)==0,"cleanup symlink fixtures");
    CHECK(mkfifo(path,0600)==0,"replace recovery journal with FIFO");
    errno=0;
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,
          "FIFO recovery journal rejected without blocking read");
    errno=0;
    CHECK(arcum_seal_recovery_begin(dir,1)==-1,
          "FIFO recovery journal rejected without blocking begin");
    CHECK(unlink(path)==0,"cleanup FIFO recovery journal");
    CHECK(chmod(dir,0755)==0,"broaden recovery runtime directory permissions");
    errno=0;
    CHECK(arcum_seal_recovery_read(dir,&s)==-1 && errno==EPERM,
          "0755 runtime directory rejected by recovery read");
    errno=0;
    CHECK(arcum_seal_recovery_begin(dir,2)==-1 && errno==EPERM,
          "0755 runtime directory rejected by recovery begin");
    CHECK(chmod(dir,0700)==0,"restore private recovery runtime directory");
    char dir_alias[128];
    CHECK(snprintf(dir_alias,sizeof dir_alias,"%s-link",dir)<(int)sizeof dir_alias,
          "recovery runtime directory alias path");
    CHECK(symlink(dir,dir_alias)==0,"create symlinked recovery runtime directory");
    CHECK(arcum_seal_recovery_read(dir_alias,&s)==-1,
          "symlinked recovery runtime directory rejected by read");
    CHECK(arcum_seal_recovery_begin(dir_alias,2)==-1,
          "symlinked recovery runtime directory rejected by begin");
    CHECK(unlink(dir_alias)==0,"remove symlinked recovery runtime fixture");
    CHECK(rmdir(dir)==0,"cleanup directory");
    puts("PASS seal recovery: ordered transitions, dual-Guardian-loss terminal state, owner-proof generation rollover, valid-CRC tampering, corruption and alias rejection");
    return 0;
}
