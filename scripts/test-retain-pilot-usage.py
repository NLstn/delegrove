"""Offline bounded-journal tests; no host or real user data."""
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid

SCRIPT = Path(__file__).with_name("retain-pilot-usage.py")


class RetainerTests(unittest.TestCase):
    def test_exact_bounded_private_window(self):
        uid = str(uuid.uuid4())
        node = "synthetic-node"
        values = [{"podUID": uid, "node": node, "observedAt": "2026-12-30T00:00:00Z", "cpuUsec": i}
                  for i in range(40)]
        values += [{"podUID": str(uuid.uuid4()), "node": node,
                    "observedAt": "2026-12-30T00:00:00Z", "memoryPeakBytes": 123}]
        with tempfile.TemporaryDirectory() as d:
            output = Path(d)/"usage.jsonl"
            r = subprocess.run([sys.executable, str(SCRIPT), str(output)],
                               input="".join(json.dumps(x)+"\n" for x in values), text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "")
            rows = [json.loads(x) for x in output.read_text().splitlines()]
            self.assertEqual([x["cpuUsec"] for x in rows if x["podUID"]==uid], list(range(8,40)))
            self.assertEqual(len(rows),33)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o600)

    def test_invalid_sample_never_printed(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/"usage.jsonl"
            r=subprocess.run([sys.executable,str(SCRIPT),str(output)],
                             input='{"private-canary":"synthetic"}\n',text=True,capture_output=True)
            self.assertNotEqual(r.returncode,0)
            self.assertNotIn("private-canary",r.stdout+r.stderr)
            self.assertEqual(output.read_bytes(),b"")


if __name__=="__main__":
    unittest.main()
