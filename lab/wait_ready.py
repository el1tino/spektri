"""Wait until every endpoint in the lab scope file accepts TCP connections.

Runs inside the lab network (the scanner container), before a scan:

    docker compose -f lab/docker-compose.yml --profile scan run --rm scanner \
        python /lab/wait_ready.py

Only opens and closes TCP connections to the scope's own endpoints.
"""

from __future__ import annotations

import re
import socket
import sys
import time
from pathlib import Path

SCOPE = Path(__file__).with_name("scope.yaml")
ENDPOINT = re.compile(r"^\s*-\s*[a-z]+://([0-9.]+):([0-9]+)\s*$", re.MULTILINE)
DEADLINE_SECONDS = 120


def reachable(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def main() -> int:
    waiting = {(h, int(p)) for h, p in ENDPOINT.findall(SCOPE.read_text(encoding="utf-8"))}
    if not waiting:
        print(f"no endpoints found in {SCOPE}")
        return 2
    deadline = time.monotonic() + DEADLINE_SECONDS
    while waiting and time.monotonic() < deadline:
        waiting = {ep for ep in waiting if not reachable(*ep)}
        if waiting:
            time.sleep(2)
    for host, port in sorted(waiting):
        print(f"not accepting connections after {DEADLINE_SECONDS} s: {host}:{port}")
    if not waiting:
        print("all lab endpoints accept connections")
    return 1 if waiting else 0


if __name__ == "__main__":
    sys.exit(main())
