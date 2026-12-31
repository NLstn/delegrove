#!/usr/bin/env python3
"""CI-only bounded protected journal for synthetic host usage observations.

The existing trusted host observer emits one complete JSON object per line.
Keep only the most recent 32 samples for at most 512 exact Pod/node identities.
A complete atomic file snapshot avoids unbounded JSONL growth and a reader
racing a partially rewritten file. Neither IDs nor samples are printed.
"""
from collections import defaultdict, deque
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import uuid

MAX_IDENTITIES = 512
MAX_SAMPLES = 32
MAX_LINE = 512
MAX_BYTES = 8 * 1024 * 1024


def validate(line):
    if len(line) > MAX_LINE:
        raise ValueError("oversized sample")
    obj = json.loads(line)
    if not isinstance(obj, dict) or set(obj) - {"podUID", "node", "observedAt", "cpuUsec", "memoryPeakBytes"}:
        raise ValueError("invalid sample")
    if str(uuid.UUID(obj["podUID"])) != obj["podUID"] or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", obj["node"]):
        raise ValueError("invalid identity")
    t = datetime.fromisoformat(obj["observedAt"])
    if t.utcoffset() is None:
        raise ValueError("unscoped sample clock")
    values = [obj[k] for k in ("cpuUsec", "memoryPeakBytes") if k in obj]
    if not values or any(type(v) is not int or v < 0 or v >= 2**63 for v in values):
        raise ValueError("invalid counters")
    return obj


def snapshot(path, rows):
    data = b"".join(json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode()+b"\n"
                    for key in sorted(rows) for obj in rows[key])
    if len(data) > MAX_BYTES:
        raise ValueError("bounded observation journal exceeded")
    # NamedTemporaryFile is exclusive and owner-only on this guarded host.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".usage-", delete=False) as handle:
        temp = handle.name
        try:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)


def run(path, stream):
    rows = defaultdict(lambda: deque(maxlen=MAX_SAMPLES))
    snapshot(path, rows)
    last = time.monotonic()
    for line in stream:
        sample = validate(line)
        key = (sample["podUID"], sample["node"])
        if key not in rows and len(rows) >= MAX_IDENTITIES:
            raise ValueError("bounded observation identities exceeded")
        rows[key].append(sample)
        now = time.monotonic()
        if now-last>=1:
            snapshot(path,rows)
            last=now
    snapshot(path,rows)


if __name__ == "__main__":
    try:
        if len(sys.argv)!=2:
            raise ValueError("explicit fixture journal required")
        run(Path(sys.argv[1]),sys.stdin.buffer)
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        # Never output a raw Pod identity or host sample on an error path.
        print("bounded synthetic usage observation journal failed",file=sys.stderr)
        sys.exit(1)
