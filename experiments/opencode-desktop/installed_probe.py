"""Qualify the ordinary native plugin discovery/consent path in a disposable profile.

This never uses --plugin-dir, modifies real user settings, or contacts a real
backend. The scripted clicks are the synthetic user's acceptance and denial
of this locally built, reviewed artifact's single network capability. The pinned
Desktop's documented rooted write harness persists only in a fresh temporary
profile. Its bundled, separately pinned CLI runs on loopback with an empty
local session; no prompts or model requests are made.
"""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zipfile import ZipFile

from panel_probe import certificate, frame, read_frame, scripted_steps, SESSION, EXECUTION, CHALLENGE, CODE, REPLY, PLUGIN
from probe import SHA256, host_env

# The rooted live fixture also opens the actual local session. Allow slower
# hosted software rendering, without changing production connection deadlines.
ROOTED_CAPTURE_TIMEOUT = 120


def run(binary, env, root, name, steps, seconds, sidecar):
    script, tree = root / f"{name}-script.json", root / f"{name}-tree.json"
    script.write_text(json.dumps(steps))
    result = subprocess.run([binary, "--tree", tree, "--scene", "session", "--realtime", "--script", script,
                             "--at", str(seconds), "--", "--plugin-index", "--harness-writes", "--live",
                             "--server", sidecar[0], "--session", sidecar[1]], env=env, cwd=root,
                            check=False, capture_output=True, text=True, timeout=ROOTED_CAPTURE_TIMEOUT)
    output = (result.stdout + result.stderr).replace(env["OPENCODE_SERVER_PASSWORD"], "[fixture password]")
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


@contextlib.contextmanager
def local_sidecar(binary, root, desktop_env):
    """Use the CLI shipped within the verified release, never an ambient server."""
    cli = binary.parents[1] / "share/opencode/opencode-cli"
    if hashlib.file_digest(cli.open("rb"), "sha256").hexdigest() != "bf3ddd8cf109662af4653847461b6e557dc3cf5b1595af72bfea8dbc837f9f6a":
        raise ValueError("unexpected bundled 2.7.0 sidecar")
    home = root / "cli-home"
    home.mkdir(mode=0o700)
    env = host_env(home, None)
    password = secrets.token_urlsafe(32)
    env["OPENCODE_SERVER_PASSWORD"] = desktop_env["OPENCODE_SERVER_PASSWORD"] = password
    env["OPENCODE_SERVER_USERNAME"] = "opencode"
    env.update({"OPENCODE_DISABLE_AUTOUPDATE": "true", "OPENCODE_DISABLE_MODELS_FETCH": "true",
                "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true", "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
                "OPENCODE_CONFIG_PROJECT_DISABLE": "1", "OPENCODE_DISABLE_CLAUDE_CODE": "1",
                "OPENCODE_DISABLE_FILEWATCHER": "1", "OPENCODE_DISABLE_FFF": "1",
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "CI": "true"})
    auth = {"Authorization": "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([cli, "serve", "--hostname", "127.0.0.1", "--port", str(port)],
                            cwd=home, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.monotonic() + 30
        while time.monotonic() < end:
            if proc.poll() is not None:
                raise RuntimeError("disposable native sidecar exited")
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                c.request("GET", "/api/info", headers=auth)
                response = c.getresponse()
                response.read(65536)
                if response.status == 200:
                    break
            except OSError:
                pass
            finally:
                c.close()
            time.sleep(.25)
        else:
            raise RuntimeError("disposable native sidecar unavailable")
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            # The panel belongs to a genuine native session view. Create only
            # an empty local session; never submit a prompt or model call.
            c.request("POST", "/api/session", json.dumps({"location": {"directory": str(home)}}),
                      headers={**auth, "Content-Type": "application/json"})
            response = c.getresponse()
            raw = response.read(65536)
            if response.status not in (200, 201):
                raise RuntimeError(f"disposable local session create returned {response.status}")
            session = json.loads(raw)
            session = session.get("data", session)
            session_id = session["id"]
            if not isinstance(session_id, str) or not session_id or len(session_id) > 256:
                raise RuntimeError("no local fixture session")
        finally:
            c.close()
        yield f"http://127.0.0.1:{port}", session_id
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        desktop_env.pop("OPENCODE_SERVER_PASSWORD", None)


def verify_persisted_origin(root, origin):
    # Inspect only the exact disposable plugin namespace, not any user profile.
    database = root / "data/rune-opencode/opencode.sqlite"
    with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT key,value FROM state WHERE name=?", ("plugin.delegrove",)).fetchall()
        trust = db.execute("SELECT sha256 FROM plugin_trust WHERE id=?", ("delegrove",)).fetchone()
    if len(rows) != 1 or rows[0][0] != "delegrove-origin" or json.loads(rows[0][1]) != origin:
        raise RuntimeError("rooted plugin store is not exactly the normalized origin")
    if not trust or not isinstance(trust[0], str) or len(trust[0]) != 64:
        raise RuntimeError("content-bound package consent was not durable")


def probe(binary, icd):
    if hashlib.file_digest(binary.open("rb"), "sha256").hexdigest() != SHA256:
        raise ValueError("use pinned Desktop 2.7.0 Linux amd64 executable")
    with tempfile.TemporaryDirectory(prefix="delegrove-installed-native-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = host_env(home, icd)
        rooted = root / "rooted"
        rooted.mkdir(mode=0o700)
        env["RUNE_DIRS_ROOT"] = str(rooted)
        destination = rooted / "data/rune-opencode/plugins"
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
                    self.connection.settimeout(ROOTED_CAPTURE_TIMEOUT + 5)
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

        with local_sidecar(binary, root, env) as sidecar, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                origin = f"https://localhost:{server.server_port}"
                out, elements = run(binary, env, root, "unapproved", [], 7, sidecar)
                capabilities = {e["key"] for e in elements if str(e.get("key", "")).startswith("plugin-trust-cap-")}
                if (capabilities != {"plugin-trust-cap-network"} or not keyed(elements, "plugin-trust-enable")
                        or not contains(elements, "Send HTTP and WebSocket network requests")
                        or keyed(elements, "plugin-titlebar-delegrove.launcher") or events):
                    raise RuntimeError("ordinary discovery did not show the expected network consent before loading")
                print("PASS ordinary package: consent required; no network or launcher", flush=True)
                out, elements = run(binary, env, root, "declined", [{"t": 7.5, "type": "tap", "key": "plugin-trust-later"}], 9.5, sidecar)
                if keyed(elements, "plugin-titlebar-delegrove.launcher") or keyed(elements, "plugin-trust-enable") or events:
                    raise RuntimeError("declined package loaded, consent was not dismissed, or contacted network")
                print("PASS ordinary package: explicit Not now leaves plugin inactive", flush=True)
                out, elements = run(binary, env, root, "enabled", [{"t": 7.5, "type": "tap", "key": "plugin-trust-enable"}], 12, sidecar)
                if "plugins: record saved: delegrove enabled=true trusted=" not in out or events:
                    raise RuntimeError("actual rooted host did not save explicit consent")
                steps = [{**s, "t": s["t"] + 8.5} for s in scripted_steps(origin)]
                out, elements = run(binary, env, root, "connected", steps, 19, sidecar)
                if (not contains(elements, REPLY) or contains(elements, CODE) or events[:3] != ["contact", "pair", "reply"]
                        or "unexpected-second-frame" in events or "unexpected-headers" in events):
                    raise RuntimeError(f"ordinary approved package failed native WSS display: {events}")
                print("PASS ordinary package: explicit Enable, exact TLS pairing, completed reply", flush=True)
                # The official rooted harness permits actual app persistence.
                # Open the panel without another trust click or connection.
                out, elements = run(binary, env, root, "restart", [{"t": 7, "type": "tap", "key": "plugin-titlebar-delegrove.launcher"}], 10, sidecar)
                if (not keyed(elements, "delegrove-origin") or not contains(elements, origin) or contains(elements, REPLY)
                        or contains(elements, CODE) or contains(elements, SESSION) or events.count("contact") != 1
                        or keyed(elements, "plugin-trust-enable")):
                    raise RuntimeError("fresh native process displayed private content or automatically reconnected")
                verify_persisted_origin(rooted, origin)
                print("PASS ordinary package: rooted restart retains only approved package trust and origin; no conversation, session or auto-connect", flush=True)
                # Modify only the disposable extracted copy, never the source
                # package. A changed content hash must require fresh trust.
                local_copy = destination / "delegrove/init.ts"
                with local_copy.open("a", encoding="utf-8") as changed:
                    changed.write("\n// Disposable changed-package consent test.\n")
                out, elements = run(binary, env, root, "changed-package", [], 7, sidecar)
                if (not keyed(elements, "plugin-trust-enable") or keyed(elements, "plugin-titlebar-delegrove.launcher")
                        or contains(elements, REPLY) or events.count("contact") != 1):
                    raise RuntimeError("changed package reused old trust or private conversation")
                print("PASS ordinary package: changed content requires fresh consent", flush=True)
            finally:
                server.shutdown()
                worker.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    probe(args.desktop, args.vulkan_icd)
