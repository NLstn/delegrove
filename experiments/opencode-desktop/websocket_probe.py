"""Check incremental native WebSocket delivery and redirect behavior on loopback."""
import argparse
import base64
import hashlib
import http.client
import json
import ssl
import subprocess
from pathlib import Path
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from probe import SHA256, MANIFEST, host_env, launch, plugin

SOURCE = """import plugin from "@opencode/plugin"
export default plugin.defineWindow((ctx) => {
 const ws = ctx.GetService("WebSocket")
 const http = ctx.GetService("Http")
 const conn = ws.Connect("ws://127.0.0.1:PORT/stream",
   {headers: {"Authorization": "Bearer synthetic-not-a-credential"}})
 conn.Message.Connect(async msg => {
   if (msg.binary || (msg.text !== "one" && msg.text !== "two")) return
   await http.FetchAsync({url:"http://127.0.0.1:PORT/observed?event="+msg.text, timeout:2})
 })
 conn.Closed.Connect(() => {
   const redirect = ws.Connect("ws://127.0.0.1:PORT/redirect",
     {headers: {"Authorization":"Bearer synthetic-not-a-credential"}})
   redirect.Opened.Connect(async () => {
     await http.FetchAsync({url:"http://127.0.0.1:PORT/observed?event=redirect-open", timeout:2})
     redirect.Close()
   })
   redirect.Error.Connect(async () => {
     await http.FetchAsync({url:"http://127.0.0.1:PORT/observed?event=redirect-error", timeout:2})
     const tls = ws.Connect("wss://127.0.0.1:TLSPORT/tls-target",
       {headers: {"Authorization":"Bearer synthetic-not-a-credential"}})
     tls.Opened.Connect(async () => {
       await http.FetchAsync({url:"http://127.0.0.1:PORT/observed?event=tls-open", timeout:2})
       tls.Close()
     })
     tls.Error.Connect(async () => {
       await http.FetchAsync({url:"http://127.0.0.1:PORT/observed?event=tls-error", timeout:2})
     })
   })
 })
})
"""
DUMMY = "Bearer synthetic-not-a-credential"


def probe(binary, icd):
    with binary.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
            raise ValueError("use the pinned Linux amd64 executable")
    witnesses, headers = [], {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_HEAD(self):
            if self.path != "/tls-probe" or self.headers.get("Authorization"):
                return self.send_error(404)
            self.send_response(204)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

        def do_GET(self):
            path = urlsplit(self.path)
            if path.path == "/observed":
                event = parse_qs(path.query).get("event", [""])[0]
                witnesses.append((event, time.monotonic()))
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            headers[path.path] = self.headers.get("Authorization") == DUMMY
            if path.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"ws://127.0.0.1:{second.server_port}/target")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path.path not in ("/stream", "/target", "/tls-target"):
                return self.send_error(404)
            key = self.headers.get("Sec-WebSocket-Key", "")
            if not key:
                return self.send_error(400)
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.close_connection = True
            if path.path == "/stream":
                for value in (b"one", b"two"):
                    self.wfile.write(bytes([0x81, len(value)]) + value)
                    self.wfile.flush()
                    witnesses.append(("sent-" + value.decode(), time.monotonic()))
                    time.sleep(2)
                witnesses.append(("close-sent", time.monotonic()))
            self.wfile.write(b"\x88\x02\x03\xe8")
            self.wfile.flush()

    with tempfile.TemporaryDirectory(prefix="delegrove-ws-probe-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = host_env(home, icd)
        cert, key = root / "leaf.pem", root / "leaf.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=15)
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_context.load_cert_chain(cert, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as main, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as second, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as tls:
            tls.socket = tls_context.wrap_socket(tls.socket, server_side=True)
            servers = (main, second, tls)
            threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
            for thread in threads:
                thread.start()
            try:
                # Prove the fixture can negotiate modern TLS when this exact
                # disposable certificate is trusted. The native process still
                # receives no trust override. A separate HEAD path carries no
                # application data or authorization marker.
                trusted = ssl.create_default_context(cafile=str(cert))
                trusted.minimum_version = ssl.TLSVersion.TLSv1_2
                connection = http.client.HTTPSConnection("127.0.0.1", tls.server_port, context=trusted, timeout=3)
                try:
                    connection.connect()
                    if connection.sock.version() not in ("TLSv1.2", "TLSv1.3"):
                        raise RuntimeError("fixture did not negotiate modern TLS")
                    connection.request("HEAD", "/tls-probe")
                    response = connection.getresponse()
                    if response.status != 204 or response.read():
                        raise RuntimeError("trusted TLS fixture probe failed")
                finally:
                    connection.close()
                directory = plugin(root, "websocket",
                                   MANIFEST.replace("capabilities = []", 'capabilities = ["network"]'),
                                   SOURCE.replace("TLSPORT", str(tls.server_port)).replace("PORT", str(main.server_port)))
                launch(binary, env, directory, root / "tree.json", "--realtime", "--at", "15")
            finally:
                for s in servers:
                    s.shutdown()
                for thread in threads:
                    thread.join(timeout=3)
    times = dict(witnesses)
    if not headers.get("/stream") or not headers.get("/redirect"):
        raise RuntimeError("native handshake did not carry exact dummy marker")
    if not all(name in times for name in ("sent-one", "one", "sent-two", "two", "close-sent")):
        raise RuntimeError(f"native incremental witnesses missing: {sorted(times)}")
    if not (times["sent-one"] <= times["one"] < times["sent-two"] <= times["two"] < times["close-sent"]):
        raise RuntimeError("native WebSocket frames not received incrementally")
    if "redirect-error" not in times or "redirect-open" in times or "/target" in headers:
        raise RuntimeError("native redirect was not rejected before contacting its target")
    if "tls-error" not in times or "tls-open" in times or "/tls-target" in headers:
        raise RuntimeError("native untrusted TLS was not rejected before application data")
    return {"desktop": "2.7.0", "incremental": True,
            "first_frame_to_receipt_s": round(times["one"] - times["sent-one"], 3),
            "second_frame_to_receipt_s": round(times["two"] - times["sent-two"], 3),
            "redirect_opened": "redirect-open" in times,
            "redirect_target_contacted": "/target" in headers,
            "redirect_target_authorization_marker": headers.get("/target"),
            "untrusted_tls_opened": "tls-open" in times,
            "untrusted_tls_target_contacted": "/tls-target" in headers,
            "untrusted_tls_error": "tls-error" in times}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    print(json.dumps(probe(args.desktop, args.vulkan_icd), sort_keys=True))
