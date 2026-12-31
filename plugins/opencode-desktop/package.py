"""Build the exact, dependency-free experimental GUI plugin archive locally."""

import argparse
from pathlib import Path
import re
import tomllib
from zipfile import ZIP_STORED, ZipFile, ZipInfo

SOURCE = Path(__file__).resolve().parent
FILES = ("plugin.toml", "init.ts", "destination.ts", "conversation.ts")


def build(output: Path) -> Path:
    manifest = tomllib.loads((SOURCE / "plugin.toml").read_text())
    if manifest["id"] != "delegrove" or manifest["entry"] != "init.ts":
        raise ValueError("unexpected plugin identity or entry")
    version = manifest["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        raise ValueError("unexpected plugin version")
    # Deliberately allowlist runtime sources: no tests, local credentials,
    # node_modules, arbitrary files, native executable, or install scripts.
    contents = {}
    for name in FILES:
        source = SOURCE / name
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"missing or unexpected source: {name}")
        contents[name] = source.read_bytes()
    output.mkdir(parents=True, exist_ok=True)
    target = output / f"delegrove-opencode-desktop-{version}.zip"
    with ZipFile(target, "x", compression=ZIP_STORED) as archive:
        for name, content in contents.items():
            info = ZipInfo(f"delegrove/{name}", (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(build(args.output))
