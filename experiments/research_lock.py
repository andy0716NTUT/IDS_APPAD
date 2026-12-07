"""Hold a kernel lock for one research session; process exit releases it.

Start `python -u -m experiments.research_lock hold` as a long running tool
session, retain its session id, and Ctrl+C it only after the research checkpoint.
No secrets or model contexts are stored. Never remove a live lock file.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import time

LOCK = Path(__file__).resolve().parents[1] / ".research-runtime" / "research.lock"


class ResearchLock:
    def __init__(self, path: Path = LOCK):
        self.path = path
        self.stream = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.stream = self.path.open("a+b")
        if self.path.stat().st_size == 0:
            self.stream.write(b"0")
            self.stream.flush()
        self.stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.stream.close()
            self.stream = None
            raise BlockingIOError("another research session holds the lock") from None
        return self

    def __exit__(self, *_):
        if self.stream:
            self.stream.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream, fcntl.LOCK_UN)
            self.stream.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["hold", "probe"])
    parser.add_argument("--owner", default="scheduled-research")
    args = parser.parse_args()
    try:
        with ResearchLock():
            print(json.dumps({"status": "ACQUIRED", "owner": args.owner, "pid": os.getpid()}), flush=True)
            if args.action == "hold":
                try:
                    while True:
                        time.sleep(1)
                except KeyboardInterrupt:
                    pass
    except BlockingIOError:
        print('{"status":"SKIPPED_ACTIVE_RESEARCH"}', flush=True)
        return 75
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
