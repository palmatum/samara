#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Refuse identifiers from real machines in the repository.

Test fixtures are often captured from real hosts, and a capture carries
the host's addresses, account SIDs, user names and e-mail addresses. This
repository is public, so every such value must be a placeholder:

* IPv4 addresses: loopback, 0.0.0.0, or the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 5737);
* Windows SIDs: no domain or machine part longer than four digits (real
  ones are random 32-bit numbers: use S-1-5-21-1-2-3-1001);
* e-mail addresses: example.com/.org/.net, *.example, *.test, *.invalid or
  GitHub's noreply addresses;
* home directories: a placeholder name (alice, bob, ...);
* Windows build and update numbers (10.0.26100.4061, KB5058411): a
  machine's exact patch level is part of its posture, so each one must be
  a listed placeholder, never one read off a real machine.

Anything else must be listed, with a reason, in
scripts/private-data-allow.txt. Usage:

    check-private-data.py            # every tracked file
    check-private-data.py --staged   # what is staged for commit
    check-private-data.py --stdin    # text on stdin (a PR body, say)
    check-private-data.py --self-test
"""

import ipaddress
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOW_FILE = ROOT / "scripts" / "private-data-allow.txt"
# The allowlist, and this file, whose self-test samples are made up.
SKIP = {"Cargo.lock", "scripts/private-data-allow.txt", "scripts/check-private-data.py"}

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)")
SID = re.compile(r"S-1-5-21(?:-\d+)+")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
BUILD = re.compile(r"(?<![\d.])(10\.0\.\d{5}\.\d+|KB\d{6,8})(?![\d])")
HOME = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\{1,2}Users\\{1,2})([A-Za-z0-9._-]+)")

DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
EMAIL_OK = re.compile(
    r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost)$"
    r"|^users\.noreply\.github\.com$",
    re.I,
)
HOME_OK = {
    "alice", "bob", "carol", "mallory", "eve", "a", "b", "x", "user",
    "Public", "Shared", "Default", "Guest", "runner", "Default User",
}


def allowed():
    out = set()
    for line in ALLOW_FILE.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(line)
    return out


def problems(text, allow):
    """(line number, value, why) for each identifier that isn't a placeholder."""
    for n, line in enumerate(text.splitlines(), 1):
        for m in IPV4.finditer(line):
            v = m.group(1)
            try:
                ip = ipaddress.ip_address(v)
            except ValueError:
                continue  # a version number, say 10.0.26100.1
            if str(ip) == "0.0.0.0" or any(ip in net for net in DOC_NETS):
                continue
            if v not in allow:
                yield n, v, "an IP address outside the documentation ranges"
        for m in SID.finditer(line):
            parts = m.group(0).split("-")[4:]
            if any(len(p) > 4 for p in parts[:3]) and m.group(0) not in allow:
                yield n, m.group(0), "a real-looking Windows SID"
        for m in EMAIL.finditer(line):
            if not EMAIL_OK.search(m.group(1)) and m.group(0) not in allow:
                yield n, m.group(0), "an e-mail address outside example domains"
        for m in BUILD.finditer(line):
            if m.group(1) not in allow:
                yield n, m.group(1), "a Windows build or update number"
        for m in HOME.finditer(line):
            if m.group(1) not in HOME_OK and m.group(0) not in allow:
                yield n, m.group(0), "a home directory with a real-looking name"


def tracked():
    names = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout.split(b"\0")
    for name in names:
        name = name.decode()
        if not name or name in SKIP:
            continue
        p = ROOT / name
        if p.is_symlink() or not p.is_file():
            continue
        data = p.read_bytes()
        if b"\0" in data[:8192]:
            continue
        yield name, data.decode("utf-8", "replace")


def staged():
    names = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
        cwd=ROOT, capture_output=True, check=True,
    ).stdout.split(b"\0")
    for name in names:
        name = name.decode()
        if not name or name in SKIP:
            continue
        data = subprocess.run(
            ["git", "show", f":{name}"], cwd=ROOT, capture_output=True, check=True
        ).stdout
        if b"\0" in data[:8192]:
            continue
        yield name, data.decode("utf-8", "replace")


def self_test():
    """Each rule refuses a real-looking value and passes its placeholder."""
    refused = [
        "10.20.30.40", "172.16.4.2", "192.168.1.10", "8.8.8.8",
        "S-1-5-21-3623811015-3361044348-30300820-1013",
        "someone@gmail.com", "/Users/jsmith/x", r"C:\Users\jsmith",
        "/home/jsmith", "10.0.22631.9999", "KB5099999",
    ]
    passed = [
        "127.0.0.1", "0.0.0.0", "192.0.2.7", "198.51.100.1", "203.0.113.9",
        "S-1-5-21-1-2-3-1001", "S-1-5-18", "alice@example.com", "a@b.test",
        "1+x@users.noreply.github.com", "/Users/alice", r"C:\Users\Public",
        "version 1.2.3", "10.0.26100.2314", "Windows 10.0.26100",
    ]
    allow = allowed()
    for v in refused:
        assert list(problems(v, set())), f"not refused: {v}"
    for v in passed:
        assert not list(problems(v, allow)), f"refused: {v}"
    print("check-private-data: self-test passed")


def main(argv):
    if "--self-test" in argv:
        self_test()
        return 0
    allow = allowed()
    if "--stdin" in argv:
        sources = [("<stdin>", sys.stdin.read())]
    elif "--staged" in argv:
        sources = staged()
    else:
        sources = tracked()
    bad = 0
    for name, text in sources:
        for n, value, why in problems(text, allow):
            print(f"{name}:{n}: {value}: {why}", file=sys.stderr)
            bad += 1
    if bad:
        print(
            f"\n{bad} identifier(s) that may come from a real machine. Replace "
            "them with placeholders (see the top of scripts/check-private-data.py), "
            "or list a known placeholder in scripts/private-data-allow.txt.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
