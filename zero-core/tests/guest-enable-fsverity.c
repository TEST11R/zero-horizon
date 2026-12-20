#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: enable-fsverity PATH\n"); return 2; }
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { fprintf(stderr, "open %s: %s\n", argv[1], strerror(errno)); return 1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        fprintf(stderr, "fixture must be singly-linked regular file: %s\n", strerror(errno));
        close(fd); return 1;
    }
    struct fsverity_enable_arg arg;
    memset(&arg, 0, sizeof arg);
    arg.version = 1; arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256; arg.block_size = 4096;
    if (ioctl(fd, FS_IOC_ENABLE_VERITY, &arg) != 0) {
        fprintf(stderr, "FS_IOC_ENABLE_VERITY %s: %s\n", argv[1], strerror(errno));
        close(fd); return 1;
    }
    close(fd);
    printf("PASS fs-verity enabled: %s\n", argv[1]);
    return 0;
}
