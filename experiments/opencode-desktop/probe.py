"""Probe the pinned OpenCode Desktop plugin host, using synthetic loopback data only."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# Linux amd64 executable extracted from the official v2.7.0 release .deb.
SHA256 = "b65f7d7955088f59b692ed68e43d03950f8f92321a6fab8f6b143b7a77c40c35"
MANIFEST = """id = "delegrove-probe"
name = "Delegrove probe"
version = "0.0.1"
contract = "1.22"
entry = "init.ts"
description = "Disposable GUI contract probe"
capabilities = []
"""
GUI = """import plugin from "@opencode/plugin"
import ui from "@opencode/ui"
export default plugin.defineWindow((ctx) => {
  const layout = ctx.GetService("Layout")
  ctx.AddCommand({id:"open",title:"Delegrove: Open probe",
    run: () => layout.OpenPanel("probe")})
  ctx.AddPanel({id:"probe",title:"Delegrove probe",
    render: () => ui.text("Synthetic Delegrove panel ready")})
  ctx.AddTitlebarItem({id:"probe",alwaysInTitlebar:true,
    show: () => ({label:"Delegrove probe"}),
    run: () => layout.OpenPanel("probe")})
})
"""
TRANSPORT = """import plugin from "@opencode/plugin"
export default plugin.defineWindow((ctx) => {
  const http = ctx.GetService("Http")
  task.spawn(async () => {
    const response = await http.FetchAsync({
      url: "http://127.0.0.1:PORT/stream",
      headers: {"Accept":"text/event-stream"}, timeout: 8
    })
    await http.FetchAsync({
      url: "http://127.0.0.1:PORT/observed?status=" + response.status +
        "&both=" + (response.text.includes("id: 1") &&
                    response.text.includes("id: 2")),
      timeout: 2
    })
  })
})
"""


def plugin(root, name, manifest, source):
    directory = root / name
    directory.mkdir()
    (directory / "plugin.toml").write_text(manifest, encoding="utf-8")
    (directory / "init.ts").write_text(source, encoding="utf-8")
    return directory


def host_env(root, icd):
    result = {"HOME": str(root), "PATH": "/usr/bin:/bin"}
    for kind in ("CONFIG", "DATA", "CACHE", "STATE", "RUNTIME"):
        path = root / kind.lower()
        path.mkdir(mode=0o700)
        result["XDG_" + kind + "_HOME" if kind != "RUNTIME" else
               "XDG_RUNTIME_DIR"] = str(path)
    if icd:
        result["VK_DRIVER_FILES"] = result["VK_ICD_FILENAMES"] = str(icd)
    return result


def launch(binary, environment, directory, tree, *args, timeout=30):
    cmd = [binary, "--tree", tree, "--scene", "session", *args,
           "--", "--plugin-dir", directory]
    return subprocess.run(cmd, check=True, env=environment, cwd=directory,
                          capture_output=True, text=True, timeout=timeout)


class Witness:
    def __init__(self):
        self.events = []
        self.result = None

    def handler(self):
        witness = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                target = urlsplit(self.path)
                if target.path == "/stream" and not target.query:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for i in (1, 2):
                        data = f'id: {i}\nevent: replay\ndata: {{"synthetic":{i}}}\n\n'
                        self.wfile.write(data.encode())
                        self.wfile.flush()
                        witness.events.append((f"event-{i}", time.monotonic()))
                        time.sleep(2)
                    witness.events.append(("end", time.monotonic()))
                elif target.path == "/observed":
                    witness.result = parse_qs(target.query)
                    witness.events.append(("observed", time.monotonic()))
                    self.send_response(204)
                    self.end_headers()
                else:
                    self.send_error(404)

        return Handler


def probe(binary, icd):
    with binary.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
            raise ValueError("use the pinned Linux amd64 OpenCode Desktop 2.7.0 executable")
    with tempfile.TemporaryDirectory(prefix="delegrove-desktop-") as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir(mode=0o700)
        environment = host_env(home, icd)
        gui = plugin(root, "gui", MANIFEST, GUI)
        tree = root / "tree.json"
        index = subprocess.run(
            [binary, "--tree", tree, "--scene", "session", "--at", "2",
             "--", "--plugin-dir", gui, "--plugin-index"], check=True,
            env=environment, cwd=root, capture_output=True, text=True, timeout=30)
        output = index.stdout + index.stderr
        for expected in ("plugin: delegrove-probe 0.0.1 (contract 1.22",
                         "panel: delegrove-probe.probe Delegrove probe",
                         "command: delegrove-probe.open Delegrove: Open probe"):
            if expected not in output:
                raise RuntimeError(f"plugin registration not observed: {expected}")
        launch(binary, environment, gui, tree, "--at", "2")
        elements = json.loads(tree.read_text(encoding="utf-8"))["elements"]
        if not any(item.get("role") == "button" and
                   item.get("label") == "Delegrove probe" for item in elements):
            raise RuntimeError("native title bar control not rendered")

        witness = Witness()
        with ThreadingHTTPServer(("127.0.0.1", 0), witness.handler()) as server:
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                transport = plugin(root, "transport",
                                   MANIFEST.replace("capabilities = []",
                                                    'capabilities = ["network"]'),
                                   TRANSPORT.replace("PORT", str(server.server_port)))
                launch(binary, environment, transport, root / "transport.json",
                       "--realtime", "--at", "9")
            finally:
                server.shutdown()
                thread.join(timeout=3)
        labels = [name for name, _ in witness.events]
        if labels != ["event-1", "event-2", "end", "observed"]:
            raise RuntimeError(f"unexpected synthetic transport ordering: {labels}")
        if witness.result != {"status": ["200"], "both": ["true"]}:
            raise RuntimeError("native host did not return both exact synthetic events")
        times = dict(witness.events)
        return {"desktop": "2.7.0", "contract": "1.22",
                "registered_panel_command": True, "rendered_titlebar_control": True,
                "http_sse_response": "buffered_until_close",
                "first_event_to_response_s": round(times["observed"] - times["event-1"], 3),
                "close_to_response_s": round(times["observed"] - times["end"], 3)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    print(json.dumps(probe(args.desktop, args.vulkan_icd), sort_keys=True))
