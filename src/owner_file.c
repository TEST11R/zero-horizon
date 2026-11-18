/* Crash-consistent successful owner GET output (not a trusted host root store).
 * Refuse existing destinations; check full writes, fsync the file, then
 * fsync its containing directory to persist the NEW filename.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_file.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int sync_parent(const char *path) {
    const char *slash = strrchr(path, '/');
    char *owned = NULL;
    const char *parent = ".";
    if (slash) {
        if (slash == path) parent = "/";
        else {
            size_t n = (size_t)(slash - path);
            owned = malloc(n + 1);
            if (!owned) return -1;
            memcpy(owned, path, n);
            owned[n] = 0;
            parent = owned;
        }
    }
    int fd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    free(owned);
    if (fd < 0) return -1;
    int sync_result = fsync(fd);
    int close_result = close(fd);
    return sync_result == 0 && close_result == 0 ? 0 : -1;
}

int arcum_owner_write_new_object(const char *path, const uint8_t *data, size_t len) {
    if (!path || !*path || (len && !data)) return -1;
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                  0600);
    if (fd < 0) return -1;

    int ok = 0;
    /* The output may be created under a restrictive process umask.
     * The owner must be able to re-read it in a later process. */
    if (fchmod(fd, 0600) != 0) goto out;
    size_t written = 0;
    while (written < len) {
        ssize_t count = write(fd, data + written, len - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) goto out;
        written += (size_t)count;
    }
    if (fsync(fd) != 0) goto out;
    ok = 1;
out:
    if (close(fd) != 0) ok = 0;
    if (ok && sync_parent(path) != 0) ok = 0;
    if (!ok) {
        /* We created this destination via O_EXCL; best-effort cleanup.
         * Parent directory must be owner-controlled. */
        (void)unlink(path);
    }
    return ok ? 0 : -1;
}
