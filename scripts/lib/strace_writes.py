#!/usr/bin/env python3
"""Print the calls in strace logs that wrote outside an allowed folder.

Used by scripts/test-writes-nothing.sh. The logs come from
strace -f -y -qq -o FILE, run with the working folder CWD. A call counts
when it creates, changes or removes a file (or its mode, owner, times or
extended attributes) outside ALLOWED, or opens a network connection. Calls
that failed (= -1) are ignored, except network connections, which count
when tried. Paths are resolved: relative to the working folder or to the
folder a directory descriptor names (strace -y prints it), with . and ..
removed, so out/../elsewhere is outside out.

  strace_writes.py ALLOWED CWD LOG...
"""
import os, re, sys

allowed, cwd, logs = os.path.realpath(sys.argv[1]), sys.argv[2], sys.argv[3:]

OPENS = {"open", "openat", "openat2", "creat"}
PATHS = {  # calls that change what every path they name points at
    "mkdir", "mkdirat", "rmdir", "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "link", "linkat", "symlink", "symlinkat", "truncate", "chmod", "fchmodat", "fchmodat2",
    "chown", "lchown", "fchownat", "utime", "utimes", "futimesat", "utimensat", "mknod", "mknodat",
    "setxattr", "lsetxattr", "removexattr", "lremovexattr",
}
FDS = {"ftruncate", "fallocate", "fchmod", "fchown", "fsetxattr", "fremovexattr", "futimes"}
NET = {"connect", "sendto", "sendmsg", "sendmmsg"}
ALWAYS = {"io_uring_setup", "open_by_handle_at", "name_to_handle_at"}

line_re = re.compile(r"^(?:\[pid\s+)?(\d+\]?\s+)?(\w+)\((.*)$")
str_re = re.compile(r'"((?:[^"\\]|\\.)*)"')
fd_re = re.compile(r"\b(-?\d+|AT_FDCWD)<([^>]*)>")


def unescape(s):
    return bytes(s, "utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")


def inside(p):
    if p.startswith(("pipe:", "socket:", "anon_inode:")):
        return True
    p = os.path.normpath(p)
    return p == allowed or p.startswith(allowed + os.sep) or p in ("/dev/null", "/dev/tty")


def resolve(path, base):
    return os.path.normpath(path if os.path.isabs(path) else os.path.join(base, path))


bad = []
for log in logs:
    for line in open(log, encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        m = line_re.match(line)
        if not m or "resumed>" in line:
            continue
        name, args = m.group(2), m.group(3)
        failed = re.search(r"\)\s+=\s+-1\b", line) is not None
        if name in NET:
            if "AF_UNIX" not in args and "AF_NETLINK" not in args:
                bad.append(line)
            continue
        if name in ALWAYS:
            bad.append(line)
            continue
        if failed:
            continue
        # The folder a relative path is resolved against: the descriptor
        # strace names before the first path, else the working folder.
        base = cwd
        first = fd_re.search(args)
        if first and (not str_re.search(args) or first.start() < str_re.search(args).start()):
            base = first.group(2)
        paths = [resolve(unescape(s), base) for s in str_re.findall(args)]
        if name in OPENS:
            if not re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_TMPFILE", args):
                continue
            paths = paths[:1]
        elif name in PATHS:
            if name == "utimensat" and not paths and first:
                paths = [first.group(2)]
        elif name in FDS:
            paths = [first.group(2)] if first else ["<unknown descriptor>"]
        else:
            continue
        if not paths or any(not inside(p) for p in paths):
            bad.append(line)

print("\n".join(bad))
