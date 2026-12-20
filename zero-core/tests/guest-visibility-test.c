/* T-107 safe module-linked smoke checks for read-only visibility probes.
 * Compile the COMPLETE real guest_boot.c as an included translation unit
 * after renaming its PID-1 main. Never execute the guest boot entrypoint.
 * Operates only on this test process and nonexistent paths.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main arcum_guest_boot_entrypoint_not_called
#include "../src/guest_boot.c"
#undef main

#define CHECK(condition, name) do { if (!(condition)) { \
    fprintf(stderr, "FAIL T-107 %s line=%d errno=%d\n",name,__LINE__,errno); \
    return 1; } } while (0)

int main(void) {
    pid_t self = getpid();
    CHECK(self > 1, "test process is not disposable PID1");
    CHECK(root_visibility_pid_listed(self) == 0, "own PID listed in proc");
    CHECK(root_visibility_proc_path(self,"status",0) == 0, "own status readable");
    CHECK(root_visibility_proc_path(self,"cmdline",0) == 0, "own cmdline readable");
    CHECK(root_visibility_proc_path(self,"fd",1) == 0, "own fd directory listable");
    CHECK(root_visibility_proc_path(self,"task",1) == 0, "own task directory listable");
    CHECK(root_visibility_exe_link(self) == 0, "own exe symlink resolvable");
    CHECK(root_visibility_list_dir("/proc") == 0, "proc directory listable");
    CHECK(root_visibility_proc_path(self,"unlikely-t107-absent-file",0) == ENOENT,
          "nonexistent proc metadata denied");
    CHECK(root_visibility_read_file("/t107-nonexistent-path") == ENOENT,
          "nonexistent absolute path denied");
    puts("PASS T-107 read-only live process visibility probes: 10 production-helper checks");
    return 0;
}
