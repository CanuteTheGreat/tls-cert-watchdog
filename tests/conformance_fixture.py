#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Only a closed localhost port is used (nothing listens there, the connection is refused); no real host is contacted.

A tool that checks certificates cannot be "clean" without a trusted certificate, so the `clean` case uses
`--fail-on never` (exit 0 whatever the findings). The `findings` case is the same host with the default `--fail-on high`:
the refused connection is a HIGH finding ("Connection failed"), exit 1."""
import json
import os
import socket
import sys

work = sys.argv[1]
os.makedirs(work, exist_ok=True)
s = socket.socket()
s.bind(("127.0.0.1", 0))
closed = "127.0.0.1:%d" % s.getsockname()[1]
s.close()
common = ["--no-protocol-scan", "--timeout", "2"]
cases = {
    "clean": {"args": common + ["--fail-on", "never", closed]},
    "findings": {"args": common + [closed]},
    "bad_input": {"args": ["--file", os.path.join(work, "does-not-exist.txt")]},
    "unreachable": {"args": common + [closed]},
}
print(json.dumps({"cases": cases}), flush=True)
sys.stdin.read()
