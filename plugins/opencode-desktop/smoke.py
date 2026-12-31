"""Exercise the actual pinned native launcher with disposable headless input."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

SHA256 = "b65f7d7955088f59b692ed68e43d03950f8f92321a6fab8f6b143b7a77c40c35"
PLUGIN = Path(__file__).resolve().parent
ORIGIN = "https://delegrove.example.test"
ID = "a0000000-0000-4000-8000-000000000001"


def smoke(binary, icd):
    with binary.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
            raise ValueError("use the pinned Linux amd64 OpenCode Desktop 2.7.0 executable")
    with tempfile.TemporaryDirectory(prefix="delegrove-launcher-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin",
               "VK_DRIVER_FILES": str(icd), "VK_ICD_FILENAMES": str(icd)}
        for kind in ("CONFIG", "DATA", "CACHE", "STATE", "RUNTIME"):
            path = home / kind.lower()
            path.mkdir(mode=0o700)
            env["XDG_RUNTIME_DIR" if kind == "RUNTIME" else f"XDG_{kind}_HOME"] = str(path)
        # Each run starts with an empty launcher. No external URL is opened;
        # positive and negative checks drive the real native controls only.
        for mode, value, disabled in (
            ("owner-link", ORIGIN + "/#session=" + ID, False),
            ("foreign-origin", "https://elsewhere.example.test/#session=" + ID, True),
        ):
            steps = [
                {"t": 1, "type": "tap", "key": "plugin-titlebar-delegrove.launcher"},
                {"t": 2, "type": "tap", "key": "delegrove-origin"},
                {"t": 2.2, "type": "type", "text": ORIGIN, "every": 0.015},
                {"t": 3, "type": "tap", "key": "delegrove-session"},
                {"t": 3.2, "type": "type", "text": value, "every": 0.015},
            ]
            script, tree = root / f"{mode}.json", root / f"{mode}-tree.json"
            script.write_text(json.dumps(steps), encoding="utf-8")
            result = subprocess.run(
                [binary, "--tree", tree, "--scene", "session", "--script", script,
                 "--at", "6", "--", "--plugin-dir", PLUGIN],
                env=env, cwd=root, capture_output=True, text=True, timeout=30, check=True)
            if "plugin delegrove: Error" in result.stderr + result.stdout:
                raise RuntimeError("native plugin reported a rendering error")
            elements = json.loads(tree.read_text(encoding="utf-8"))["elements"]
            by_key = {e.get("key"): e for e in elements if e.get("key")}
            for key, role in (("delegrove-origin", "textbox"),
                              ("delegrove-session", "textbox"),
                              ("delegrove-open", "button")):
                if by_key.get(key, {}).get("role") != role:
                    raise RuntimeError(f"native launcher did not render {key}")
            button = by_key["delegrove-open"]
            if bool(button.get("disabled")) != disabled or button.get("focusable") == disabled:
                raise RuntimeError(f"native navigation gate failed: {mode}")
    print("PASS actual native launcher: same-origin session enabled; foreign origin disabled")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    smoke(args.desktop, args.vulkan_icd)
