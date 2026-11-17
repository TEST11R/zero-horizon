#!/usr/bin/env python3
"""Read-only root-side boundary audit. Does not modify the broker or security policy."""
import argparse
import ctypes
import errno
import json
import os
import platform
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)

class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]

def check(fn):
    try:
        return fn()
    except OSError as exc:
        return {"result": "denied" if exc.errno in (errno.EPERM, errno.EACCES) else "error",
                "errno": exc.errno, "error": errno.errorcode.get(exc.errno, str(exc.errno))}

def proc(pid, name):
    def run():
        with open("/proc/%d/%s" % (pid, name), "rb", buffering=0) as f:
            f.read(1)
        return {"result": "readable"}
    return check(run)

def pvm(pid):
    def run():
        # Invalid address: test the permission check without reading target data.
        buf = ctypes.create_string_buffer(1)
        local = IOVec(ctypes.cast(buf, ctypes.c_void_p), 1)
        remote = IOVec(ctypes.c_void_p(0), 1)
        libc.process_vm_readv.argtypes = [ctypes.c_int, ctypes.POINTER(IOVec),
            ctypes.c_ulong, ctypes.POINTER(IOVec), ctypes.c_ulong, ctypes.c_ulong]
        libc.process_vm_readv.restype = ctypes.c_ssize_t
        ctypes.set_errno(0)
        rc = libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
        if rc < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        return {"result": "readable"}
    return check(run)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--output", help="New JSON evidence file (will not overwrite)")
    args = parser.parse_args()
    if args.pid <= 1 or args.pid == os.getpid() or not os.path.isdir("/proc/%d" % args.pid):
        parser.error("provide a live, non-init target PID other than this process")
    evidence = {
        "schema": "arcum-root-boundary-audit-v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "kernel": platform.release(), "uid": os.geteuid(), "target_pid": args.pid,
        "scope": "read-only, same-kernel probes; no ptrace attach, signal, or policy teardown",
        "proc_maps": proc(args.pid, "maps"),
        "proc_environ": proc(args.pid, "environ"),
        "process_vm_readv_invalid_address": pvm(args.pid),
        "signal_zero": check(lambda: (os.kill(args.pid, 0), {"result": "permitted"})[1]),
    }
    evidence["verdict"] = ("FAIL" if evidence["proc_environ"]["result"] == "readable"
                           else "PARTIAL")
    evidence["limitations"] = [
        "An invalid-address process_vm_readv EFAULT is inconclusive, not a pass.",
        "kill(pid, 0) does not prove SIGKILL can be delivered.",
        "Readable maps are metadata; they do not prove plaintext disclosure.",
        "This audit does not test ptrace, bpftool detach, force_sig, or kernel compromise."
    ]
    result = json.dumps(evidence, sort_keys=True, indent=2) + "\n"
    if args.output:
        with open(args.output, "x", encoding="utf-8") as f:
            f.write(result)
    else:
        sys.stdout.write(result)
    return 1 if evidence["verdict"] == "FAIL" else 0

if __name__ == "__main__":
    sys.exit(main())
