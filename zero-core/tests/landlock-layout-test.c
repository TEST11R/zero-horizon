/* Portable, unprivileged Landlock path-layout validation.
 * No sandbox is installed and no kernel support is necessary.
 * Confirms the in-process validator refuses layouts where additive
 * writable runtime permissions would override exact-file rules.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition, message) do { if (!(condition)) { \
    fprintf(stderr, "FAIL %s line=%d errno=%d\n", message, __LINE__, errno); \
    return 1; \
} } while (0)

static int create(const char *path) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int ok = write(fd, "x", 1) == 1;
    close(fd);
    return ok ? 0 : -1;
}
int main(void) {
    char root[] = "/tmp/arcum-layout-XXXXXX";
    CHECK(mkdtemp(root) != NULL, "mkdtemp");
    char *runtime = NULL, *voldir = NULL, *poldir = NULL, *volume = NULL;
    char *policy = NULL, *insidevol = NULL, *insidepol = NULL;
    char *hardlink = NULL, *symlinkp = NULL, *symlinkv = NULL;
    CHECK(asprintf(&runtime, "%s/runtime", root) > 0, "runtime");
    CHECK(asprintf(&voldir, "%s/volumes", root) > 0, "volumes");
    CHECK(asprintf(&poldir, "%s/policies", root) > 0, "policies");
    CHECK(mkdir(runtime, 0700) == 0 && mkdir(voldir, 0700) == 0 &&
          mkdir(poldir, 0700) == 0, "mkdir");
    CHECK(asprintf(&volume, "%s/data.arcum", voldir) > 0, "volume path");
    CHECK(asprintf(&policy, "%s/policy.manifest", poldir) > 0, "policy path");
    CHECK(asprintf(&insidevol, "%s/inside.arcum", runtime) > 0, "nested volume");
    CHECK(asprintf(&insidepol, "%s/inside.manifest", runtime) > 0, "nested policy");
    CHECK(asprintf(&hardlink, "%s/policy-as-volume", voldir) > 0, "hardlink");
    CHECK(asprintf(&symlinkp, "%s/symlink.manifest", poldir) > 0, "symlink policy");
    CHECK(asprintf(&symlinkv, "%s/symlink.arcum", voldir) > 0, "symlink volume");
    CHECK(create(volume) == 0 && create(policy) == 0 &&
          create(insidevol) == 0 && create(insidepol) == 0, "create files");
    CHECK(link(policy, hardlink) == 0, "hardlink");
    CHECK(symlink(policy, symlinkp) == 0 && symlink(volume, symlinkv) == 0, "symlinks");
    CHECK(arcum_landlock_layout_safe(runtime, volume, policy) == 0,
          "separate regular file layout allowed");
    CHECK(arcum_landlock_layout_safe(runtime, insidevol, policy) != 0,
          "volume under writable runtime denied");
    CHECK(arcum_landlock_layout_safe(runtime, volume, insidepol) != 0,
          "policy under writable runtime denied");
    CHECK(arcum_landlock_layout_safe(runtime, hardlink, policy) != 0,
          "same inode via hardlink denied");
    CHECK(arcum_landlock_layout_safe(runtime, volume, symlinkp) != 0,
          "policy symlink denied");
    CHECK(arcum_landlock_layout_safe(runtime, symlinkv, policy) != 0,
          "volume symlink denied");
    CHECK(arcum_landlock_layout_safe("/", volume, policy) != 0,
          "writable runtime root denied");
    CHECK(arcum_landlock_layout_safe(runtime, "/nonexistent/volume", policy) != 0,
          "missing volume denied");
    CHECK(arcum_landlock_layout_safe(runtime, volume, "/nonexistent/policy") != 0,
          "missing policy denied");
    CHECK(arcum_landlock_layout_safe(NULL, volume, policy) != 0,
          "null runtime denied");
    unlink(symlinkv); unlink(symlinkp); unlink(hardlink);
    unlink(insidevol); unlink(insidepol); unlink(volume); unlink(policy);
    rmdir(runtime); rmdir(voldir); rmdir(poldir); rmdir(root);
    free(runtime); free(voldir); free(poldir); free(volume); free(policy);
    free(insidevol); free(insidepol); free(hardlink); free(symlinkp); free(symlinkv);
    puts("PASS Landlock path layout: distinct exact files allowed; overlap, symlinks, aliases and missing paths denied");
    return 0;
}
