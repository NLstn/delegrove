"""Measure native HTTP redirect behavior using only dummy loopback markers."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from probe import SHA256, MANIFEST, host_env, launch, plugin

SOURCE = """import plugin from "@opencode/plugin"
export default plugin.defineWindow((ctx) => {
 const http = ctx.GetService("Http")
 task.spawn(async () => {
   for (const type of ["same-port", "other-port", "other-host", "post-307", "post-308"]) {
     const post = type.startsWith("post")
     const response = await http.FetchAsync({
       url: "http://127.0.0.1:PORT/redirect?case=" + type,
       method: post ? "POST" : "GET",
       headers: {"Authorization": "Bearer synthetic-not-a-credential", "Content-Type":"text/plain"},
       ...(post ? {body:"synthetic-marker-body"} : {}),
       timeout: 3
     })
     await http.FetchAsync({
       url: "http://127.0.0.1:PORT/observed?case=" + type + "&status=" + response.status,
       timeout: 2
     })
   }
 })
})
"""
CASES = ("same-port", "other-port", "other-host", "post-307", "post-308")
HEADER = "Bearer synthetic-not-a-credential"
BODY = b"synthetic-marker-body"


def probe(binary, icd):
    with binary.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
            raise ValueError("use the pinned Linux amd64 executable")
    witnesses, reported, originals = {}, {}, {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.handle_case()

        def do_POST(self):
            self.handle_case()

        def handle_case(self):
            path = urlsplit(self.path)
            fields = parse_qs(path.query)
            case = fields.get("case", [""])[0]
            if case not in CASES:
                return self.send_error(404)
            length = int(self.headers.get("Content-Length", "0"))
            if length > 1024:
                return self.send_error(413)
            observed = {"method": self.command, "authorization_marker": self.headers.get("Authorization") == HEADER,
                        "body_marker": self.rfile.read(length) == BODY}
            if path.path == "/redirect":
                originals[case] = observed
                port = main.server_port if case in ("same-port", "other-host") else second.server_port
                host = "localhost" if case == "other-host" else "127.0.0.1"
                self.send_response(308 if case == "post-308" else 307 if case == "post-307" else 302)
                self.send_header("Location", f"http://{host}:{port}/target?case={case}")
                self.end_headers()
            elif path.path == "/target":
                witnesses[case] = observed
                self.send_response(204)
                self.end_headers()
            elif path.path == "/observed":
                reported[case] = int(fields["status"][0])
                self.send_response(204)
                self.end_headers()
            else:
                self.send_error(404)

    with tempfile.TemporaryDirectory(prefix="delegrove-redirect-probe-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = host_env(home, icd)
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as main, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as second:
            servers = (main, second)
            threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
            for thread in threads:
                thread.start()
            try:
                directory = plugin(root, "redirect",
                                   MANIFEST.replace("capabilities = []", 'capabilities = ["network"]'),
                                   SOURCE.replace("PORT", str(main.server_port)))
                launch(binary, env, directory, root / "tree.json", "--realtime", "--at", "14")
            finally:
                for s in servers:
                    s.shutdown()
                for thread in threads:
                    thread.join(timeout=3)
    if set(originals) != set(CASES) or set(reported) != set(CASES):
        raise RuntimeError("native request or status witness missing")
    for case in CASES:
        if not originals[case]["authorization_marker"] or originals[case]["body_marker"] != case.startswith("post"):
            raise RuntimeError(f"source marker missing: {case}")
    return {"desktop": "2.7.0", "cases": {case: {"status": reported[case], "target": witnesses.get(case)} for case in CASES}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    print(json.dumps(probe(args.desktop, args.vulkan_icd), sort_keys=True))
