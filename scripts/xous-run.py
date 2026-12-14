#!/usr/bin/env python3
"""Boot one hosted-mode Xous instance and, on request, scan its processes' RAM.

    xous-run.py WORK KEYFILE xous-kernel [process ...]

Runs the kernel as a child, so (with Yama ptrace_scope=1) this script may read the
memory of every process in the instance. When WORK/scan-request appears it searches
each process's readable memory for the device key (big-endian bytes, and the
byte-reversed form a little-endian limb array would hold) and writes
WORK/scan-result.json. Exits with the kernel's status.
"""
import json, os, signal, subprocess, sys, time

work, keyfile, argv = sys.argv[1], sys.argv[2], sys.argv[3:]
kernel = subprocess.Popen(argv)
signal.signal(signal.SIGTERM, lambda *_: (kernel.kill(), sys.exit(143)))


def descendants(root):
    kids = {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            s = open(f"/proc/{p}/stat").read()
            ppid = int(s[s.rfind(")") + 2:].split()[1])
            kids.setdefault(ppid, []).append(int(p))
        except OSError:
            pass
    out, todo = [], [root]
    while todo:
        pid = todo.pop()
        out.append(pid)
        todo.extend(kids.get(pid, []))
    return out


def contains(pid, patterns):
    found = {name: False for name in patterns}
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in maps:
            addr, perms = line.split()[:2]
            if not perms.startswith("r") or "[vvar" in line or "[vsyscall" in line:
                continue
            lo, hi = (int(x, 16) for x in addr.split("-"))
            try:
                mem.seek(lo)
                data = mem.read(hi - lo)
            except (OSError, ValueError, OverflowError):
                continue
            for name, pat in patterns.items():
                if pat in data:
                    found[name] = True
    return found


def scan():
    key = open(keyfile, "rb").read()
    patterns = {"key_be": key, "key_le": key[::-1]}
    result = {}
    for pid in descendants(kernel.pid):
        try:
            comm = open(f"/proc/{pid}/comm").read().strip()
            result[f"{comm}[{pid}]"] = contains(pid, patterns)
        except OSError as e:
            result[f"?[{pid}]"] = {"error": str(e)}
    return result


req = os.path.join(work, "scan-request")
while kernel.poll() is None:
    if os.path.exists(req):
        res = scan()
        tmp = os.path.join(work, "scan-result.tmp")
        with open(tmp, "w") as f:
            json.dump(res, f, indent=1)
        os.rename(tmp, os.path.join(work, "scan-result.json"))
        os.remove(req)
    time.sleep(0.05)
sys.exit(kernel.returncode)
