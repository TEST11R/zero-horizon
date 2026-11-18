/* Complete writes for legacy lab Unix-stream replies.
 * The authenticated channel has its own strict frame transport.
 * A single send() may report a short positive write; treating that
 * as success silently truncates large lab GET hex responses.
 */
#include "arcum.h"
#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>

int arcum_stream_send_all(int fd, const void *data, size_t len) {
    if (fd < 0 || (!data && len)) return -1;
    const uint8_t *p = (const uint8_t *)data;
    while (len) {
        ssize_t sent = send(fd, p, len, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (sent == 0) return -1;
        p += (size_t)sent;
        len -= (size_t)sent;
    }
    return 0;
}
