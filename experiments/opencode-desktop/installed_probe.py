"""Qualify the ordinary native plugin discovery/consent path in a disposable profile.

This never uses --plugin-dir, modifies real user settings, or contacts a real
backend. The scripted clicks are the synthetic user's acceptance and denial
of this locally built, reviewed artifact's single network capability.
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zipfile import ZipFile

from panel_probe import certificate, frame, read_frame, scripted_steps, SESSION, EXECUTION, CHALLENGE, CODE, REPLY, PLUGIN, NATIVE_CAPTURE_TIMEOUT
from probe import SHA256, host_env


def run(binary, env, root, name, steps, seconds):
    script, tree = root / f"{name}-script.json", root / f"{name}-tree.json"
    script.write_text(json.dumps(steps))
    result = subprocess.run([binary, "--tree", tree, "--scene", "session", "--realtime", "--script", script,
                             "--at", str(seconds), "--", "--plugin-index"], env=env, cwd=root,
                            check=False, capture_output=True, text=True, timeout=NATIVE_CAPTURE_TIMEOUT)
    output = result.stdout + result.stderr
    if result.returncode:
        relevant = "\n".join(line for line in output.splitlines() if "delegrove" in line.lower() or "script" in line.lower() or "error" in line.lower())
        raise RuntimeError(f"actual native host exited {result.returncode}: {relevant[-3000:]}")
    if "plugin delegrove: Error" in output:
        raise RuntimeError("actual plugin failed to load")
    elements = json.loads(tree.read_text())["elements"]
    return output, elements


def contains(elements, text):
    return any(text in str(item.get(field, "")) for item in elements for field in ("label", "text", "value"))


def keyed(elements, key):
    return next((e for e in elements if e.get("key") == key), None)


def probe(binary, icd):
    if hashlib.file_digest(binary.open("rb"), "sha256").hexdigest() != SHA256:
        raise ValueError("use pinned Desktop 2.7.0 Linux amd64 executable")
    with tempfile.TemporaryDirectory(prefix="delegrove-installed-native-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = host_env(home, icd)
        destination = home / "data/rune-opencode/plugins"
        destination.mkdir(parents=True)
        archives = [root / "build1", root / "build2"]
        built = [Path(subprocess.check_output(["python3", PLUGIN / "package.py", "--output", output], text=True).strip()) for output in archives]
        if built[0].read_bytes() != built[1].read_bytes():
            raise RuntimeError("plugin package is not reproducible")
        with ZipFile(built[0]) as archive:
            expected = {f"delegrove/{name}" for name in ("plugin.toml", "init.ts", "destination.ts", "conversation.ts")}
            if set(archive.namelist()) != expected or len(archive.infolist()) != len(expected):
                raise RuntimeError("unexpected package content")
            for name in expected:
                if archive.read(name) != (PLUGIN / Path(name).name).read_bytes():
                    raise RuntimeError("packaged source differs from reviewed source")
            archive.extractall(destination)
        ca, leaf, key = certificate(root)
        env["SSL_CERT_FILE"] = str(ca)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(leaf, key)
        events = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_GET(self):
                events.append("contact")
                if (self.path != "/desktop/conversation" or self.headers.get("Sec-WebSocket-Protocol") != "delegrove.desktop.v1"
                        or any(self.headers.get(n) for n in ("Origin", "Authorization", "Cookie", "X-Delegrove-Team"))):
                    events.append("unexpected-headers")
                    self.send_error(403)
                    return
                accept = base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                self.send_response(101)
                self.send_header("Connection", "Upgrade")
                self.send_header("Upgrade", "websocket")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.send_header("Sec-WebSocket-Protocol", "delegrove.desktop.v1")
                self.end_headers()
                self.close_connection = True
                self.connection.settimeout(12)
                try:
                    op, raw = read_frame(self.rfile)
                    if op != 1 or json.loads(raw) != {"version": 1, "type": "pair", "sessionId": SESSION, "after": 0}:
                        events.append("bad-pair")
                        return
                    events.append("pair")
                    # Keep the fixture open for the entire wall-clock bounded
                    # native capture, including slower hosted software rendering.
                    self.connection.settimeout(NATIVE_CAPTURE_TIMEOUT + 5)
                    frame(self.wfile, {"type": "challenge", "challengeId": CHALLENGE, "code": CODE, "expiresIn": 300})
                    time.sleep(1)
                    frame(self.wfile, {"type": "approved", "sessionId": SESSION, "executionId": EXECUTION, "expiresIn": 900})
                    frame(self.wfile, {"type": "replay", "sessionId": SESSION, "executionId": EXECUTION, "after": 0,
                          "page": {"replayFloor": 0, "lastSequence": 1, "gap": False,
                                   "items": [{"sequence": 1, "kind": "assistant.completed", "text": REPLY, "redacted": False}]}})
                    events.append("reply")
                    op, _ = read_frame(self.rfile)
                    events.append("closed" if op in (None, 8) else "unexpected-second-frame")
                    if op == 8:
                        self.wfile.write(b"\x88\x02\x03\xe8")
                        self.wfile.flush()
                except (OSError, ValueError, TypeError) as error:
                    events.append(f"connection-ended:{type(error).__name__}")

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                origin = f"https://localhost:{server.server_port}"
                out, elements = run(binary, env, root, "unapproved", [], 3)
                capabilities = {e["key"] for e in elements if str(e.get("key", "")).startswith("plugin-trust-cap-")}
                if (capabilities != {"plugin-trust-cap-network"} or "Installed, Waiting for your OK" not in out or not keyed(elements, "plugin-trust-enable")
                        or not contains(elements, "Send HTTP and WebSocket network requests")
                        or keyed(elements, "plugin-titlebar-delegrove.launcher") or events):
                    raise RuntimeError("ordinary discovery did not show the expected network consent before loading")
                print("PASS ordinary package: consent required; no network or launcher", flush=True)
                out, elements = run(binary, env, root, "declined", [{"t": 1.5, "type": "tap", "key": "plugin-trust-later"}], 3.5)
                if keyed(elements, "plugin-titlebar-delegrove.launcher") or events:
                    raise RuntimeError("declined package loaded or contacted network")
                print("PASS ordinary package: explicit Not now leaves plugin inactive", flush=True)
                steps = [{"t": 1.5, "type": "tap", "key": "plugin-trust-enable"}]
                steps += [{**s, "t": s["t"] + 2.5} for s in scripted_steps(origin)]
                out, elements = run(binary, env, root, "enabled", steps, 12)
                if (not contains(elements, REPLY) or contains(elements, CODE) or events[:3] != ["contact", "pair", "reply"]
                        or "unexpected-second-frame" in events or "unexpected-headers" in events):
                    raise RuntimeError(f"ordinary approved package failed native WSS display: {events}")
                print("PASS ordinary package: explicit Enable, exact TLS pairing, completed reply", flush=True)
                # The pinned headless scene does not write the app trust/store
                # database. Consent is therefore required again after restart.
                # Re-enable through the same actual UI, never a trust override.
                out, elements = run(binary, env, root, "restart", [{"t": 1.5, "type": "tap", "key": "plugin-trust-enable"},
                                              {"t": 3, "type": "tap", "key": "plugin-titlebar-delegrove.launcher"}], 5)
                if (not keyed(elements, "delegrove-origin") or contains(elements, REPLY)
                        or contains(elements, CODE) or contains(elements, SESSION) or events.count("contact") != 1
                        or keyed(elements, "plugin-trust-enable")):
                    raise RuntimeError("fresh native process displayed private content or automatically reconnected")
                print("PASS ordinary package: fresh headless process has no conversation, session or auto-connect", flush=True)
            finally:
                server.shutdown()
                worker.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    probe(args.desktop, args.vulkan_icd)
