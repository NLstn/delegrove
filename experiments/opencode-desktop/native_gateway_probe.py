"""Drive the actual native panel against the isolated real gateway fixture."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tempfile
import subprocess
import time

from panel_probe import PLUGIN, scripted_steps
from probe import SHA256, host_env

def run(binary,icd,origin,session,ca,expected):
    if hashlib.file_digest(binary.open("rb"),"sha256").hexdigest()!=SHA256:
        raise ValueError("use pinned Desktop 2.7.0 Linux amd64 executable")
    if not re.fullmatch(r"https://localhost:[0-9]{4,5}",origin) or not re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",session):
        raise ValueError("expected exact disposable loopback native gateway")
    if expected!="private synthetic desktop reply":
        raise ValueError("expected synthetic fixture marker only")
    with tempfile.TemporaryDirectory(prefix="delegrove-native-gateway-") as directory:
        root=Path(directory); home=root/"home"; home.mkdir(mode=0o700)
        env=host_env(home,icd); env["SSL_CERT_FILE"]=str(ca)
        script=root/"steps.json"; tree=root/"tree.json"
        script.write_text(json.dumps(scripted_steps(origin,session_id=session)))
        # The 22-second UI scene can exceed 60 wall-clock seconds on software
        # Vulkan renderers. Keep the scene and all assertions unchanged.
        started=time.monotonic()
        result=subprocess.run([binary,"--tree",tree,"--scene","session","--realtime","--script",script,"--at","22","--","--plugin-dir",PLUGIN],check=True,env=env,cwd=PLUGIN,capture_output=True,text=True,timeout=120)
        if "plugin delegrove: Error" in result.stderr+result.stdout:
            raise RuntimeError("actual native gateway panel error")
        els=json.loads(tree.read_text())["elements"]
        if not any(expected in " ".join(str(e.get(k,"")) for k in ("label","text","value")) for e in els):
            raise RuntimeError("actual native gateway did not render approved private reply")
        if any(e.get("key")=="delegrove-comparison" for e in els):
            raise RuntimeError("actual native gateway retained comparison code after approval")
    print(f"PASS actual Desktop UI rendered signed owner replay over the same-origin browser-approved TLS gateway; capture wall time {time.monotonic()-started:.1f}s",flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("desktop","vulkan-icd","ca"):
        p.add_argument("--"+name,required=True,type=lambda v:Path(v).resolve(strict=True))
    for name in ("origin","session","expected"):p.add_argument("--"+name,required=True)
    a=p.parse_args()
    run(a.desktop,a.vulkan_icd,a.origin,a.session,a.ca,a.expected)
