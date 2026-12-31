"""Actual native UI and WSS transport against an isolated synthetic wire server.

No Delegrove production access. The disposable CA is trusted only by the
child OpenCode process (rustls-native-certs 0.8.5's SSL_CERT_FILE). No system
trust store is modified, and the fixture never uses a real credential.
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

from probe import SHA256, host_env, launch

PLUGIN = Path(__file__).resolve().parents[2] / "plugins/opencode-desktop"
SESSION = "80000000-0000-4000-8000-000000000001"
EXECUTION = "80000000-0000-4000-8000-000000000002"
CHALLENGE = "80000000-0000-4000-8000-000000000003"
CODE = "12345678"
REPLY = "Synthetic native owner reply"
# Hosted software rendering may progress the UI script much slower than wall
# time. Preserve its exact timestamps, but bound the whole subprocess.
NATIVE_CAPTURE_TIMEOUT = 75

def certificate(root):
    ca, ca_key = root/"ca.pem", root/"ca.key"
    leaf, leaf_key, csr = root/"leaf.pem", root/"leaf.key", root/"leaf.csr"
    ext = root/"leaf.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
    for args in [
        ["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Delegrove native panel CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",ca_key,"-out",ca],
        ["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",leaf_key,"-out",csr],
        ["x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-days","1","-extfile",ext,"-out",leaf],
    ]:
        subprocess.run(["openssl",*args],check=True,capture_output=True,timeout=10)
    return ca,leaf,leaf_key

def frame(w, value):
    data = json.dumps({"version":1, **value},separators=(",",":")).encode()
    assert len(data) < 65536
    header = bytes([0x81,len(data)]) if len(data)<126 else b"\x81\x7e"+len(data).to_bytes(2,"big")
    w.write(header+data)
    w.flush()

def read_frame(r):
    header = r.read(2)
    if len(header)!=2: return None,None
    opcode, length = header[0]&15,header[1]&127
    mask = bool(header[1]&128)
    if length==126: length=int.from_bytes(r.read(2),"big")
    if length>1024 or not mask: raise ValueError("unbounded or unmasked client frame")
    key = r.read(4)
    data = r.read(length)
    return opcode, bytes(b ^ key[i%4] for i,b in enumerate(data))

def scripted_steps(origin, *, disconnect=False, change_scope=False, session_id=SESSION):
    steps=[
      {"t":1,"type":"tap","key":"plugin-titlebar-delegrove.launcher"},
      {"t":2,"type":"tap","key":"delegrove-origin"},
      {"t":2.2,"type":"type","text":origin,"every":0.015},
      {"t":3,"type":"tap","key":"delegrove-session"},
      {"t":3.2,"type":"type","text":session_id,"every":0.015},
      {"t":4.3,"type":"tap","key":"delegrove-connect"}
    ]
    if disconnect: steps.append({"t":10,"type":"tap","key":"delegrove-disconnect"})
    if change_scope: steps.extend([{"t":10,"type":"tap","key":"delegrove-session"},{"t":10.2,"type":"type","text":"x"}])
    return steps

def probe(binary, icd):
    if hashlib.file_digest(binary.open("rb"),"sha256").hexdigest()!=SHA256:
        raise ValueError("use pinned Desktop 2.7.0 Linux amd64 executable")
    with tempfile.TemporaryDirectory(prefix="delegrove-native-panel-") as directory:
        root=Path(directory)
        ca,leaf,key=certificate(root)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version=ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(leaf,key)
        for mode, at, trusted, disconnect in [
            ("challenge",7,True,False),("reply",9.5,True,False),("disconnect",12,True,True),
            ("scope-change",12,True,False),("revoked",11,True,False),("gap",11,True,False),("expired",11,True,False),
            ("untrusted",8,False,False),
        ]:
            events=[]
            class Handler(BaseHTTPRequestHandler):
                protocol_version="HTTP/1.1"
                def log_message(self,*_): pass
                def do_GET(self):
                    events.append("contact")
                    if self.path!="/desktop/conversation" or self.headers.get("Sec-WebSocket-Protocol")!="delegrove.desktop.v1" or any(self.headers.get(n) for n in ("Origin","Authorization","Cookie","X-Delegrove-Team")):
                        events.append("unexpected-headers"); self.send_error(403); return
                    accept=base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"]+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                    self.send_response(101); self.send_header("Connection","Upgrade"); self.send_header("Upgrade","websocket")
                    self.send_header("Sec-WebSocket-Accept",accept); self.send_header("Sec-WebSocket-Protocol","delegrove.desktop.v1")
                    self.end_headers(); self.close_connection=True
                    # The initial pairing remains tightly bounded. After a valid pair,
                    # keep the fixture alive through the entire native subprocess
                    # (bounded capture), not eight wall-clock seconds: hosted software
                    # rendering can advance the scripted UI clock more slowly.
                    self.connection.settimeout(8)
                    try:
                        op,raw=read_frame(self.rfile)
                        if op!=1 or json.loads(raw)!={"version":1,"type":"pair","sessionId":SESSION,"after":0}:
                            events.append("bad-pair"); return
                        events.append("pair")
                        self.connection.settimeout(NATIVE_CAPTURE_TIMEOUT + 5)
                        frame(self.wfile,{"type":"challenge","challengeId":CHALLENGE,"code":CODE,"expiresIn":300})
                        events.append("challenge")
                        # Synthetic server-only approval; actual browser authorization is
                        # independently qualified in the real Go/PostgreSQL test.
                        if mode == "challenge":
                            op,_=read_frame(self.rfile)
                            events.append("closed" if op in (None,8) else "unexpected-second-frame")
                            return
                        time.sleep(1)
                        frame(self.wfile,{"type":"approved","sessionId":SESSION,"executionId":EXECUTION,"expiresIn":1 if mode=="expired" else 900})
                        frame(self.wfile,{"type":"replay","sessionId":SESSION,"executionId":EXECUTION,"after":0,
                            "page":{"replayFloor":0,"lastSequence":1,"gap":False,"items":[{"sequence":1,"kind":"assistant.completed","text":REPLY,"redacted":False}]}})
                        events.append("reply")
                        if mode in ("revoked","gap"):
                            time.sleep(1)
                            if mode=="revoked":
                                frame(self.wfile,{"type":"reauthorize"})
                            else:
                                frame(self.wfile,{"type":"replay","sessionId":SESSION,"executionId":EXECUTION,"after":1,
                                  "page":{"replayFloor":2,"lastSequence":2,"gap":True,"items":[]}})
                            events.append(mode)
                        op,_=read_frame(self.rfile)
                        events.append("closed" if op in (None,8) else "unexpected-second-frame")
                        if op==8:
                            self.wfile.write(b"\x88\x02\x03\xe8"); self.wfile.flush()
                    except (OSError,ValueError,TypeError) as error:
                        events.append(f"connection-ended:{type(error).__name__}")
            with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
                server.socket=tls.wrap_socket(server.socket,server_side=True)
                worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
                try:
                    origin=f"https://localhost:{server.server_port}"
                    home=root/mode; home.mkdir(mode=0o700)
                    env=host_env(home,icd)
                    if trusted: env["SSL_CERT_FILE"]=str(ca)
                    script=root/(mode+".json"); tree=root/(mode+"-tree.json")
                    script.write_text(json.dumps(scripted_steps(origin,disconnect=disconnect,change_scope=mode=="scope-change")))
                    started=time.monotonic()
                    result=launch(binary,env,PLUGIN,tree,"--realtime","--script",script,"--at",str(at),timeout=NATIVE_CAPTURE_TIMEOUT)
                    if "plugin delegrove: Error" in result.stderr+result.stdout:
                        raise RuntimeError("native panel rendering error: "+(result.stderr+result.stdout)[-1500:])
                    els=json.loads(tree.read_text())["elements"]
                    labels=[str(e.get("label",""))+" "+str(e.get("text",""))+" "+str(e.get("value","")) for e in els]
                    def contains(s): return any(s in label for label in labels)
                    if trusted and ("pair" not in events or "unexpected-headers" in events or "bad-pair" in events):
                        raise RuntimeError(f"trusted native pairing did not occur: {mode} {events}")
                    if mode=="challenge" and (not contains(CODE) or contains(REPLY)):
                        raise RuntimeError(f"challenge not rendered before approval: {events} {els[-25:]}")
                    if mode in ("reply","disconnect","scope-change","revoked","gap","expired") and "reply" not in events:
                        raise RuntimeError(f"synthetic authorized frame was never sent: {mode} {events}")
                    if mode in ("revoked","gap") and mode not in events:
                        raise RuntimeError(f"synthetic revocation or gap was never sent: {mode} {events}")
                    if mode=="reply" and (not contains(REPLY) or contains(CODE)):
                        raise RuntimeError(f"authorized reply not rendered or code retained: {events} {labels[-20:]}")
                    if mode in ("disconnect","scope-change","revoked","expired","untrusted") and (contains(REPLY) or contains(CODE) or not contains("Disconnected")):
                        raise RuntimeError(f"native state not cleared: {mode} {events} {labels[-20:]}")
                    if mode=="gap" and (contains(REPLY) or contains(CODE) or not contains("History is no longer available")):
                        raise RuntimeError(f"gap did not clear native state: {events}")
                    if mode=="untrusted" and events:
                        raise RuntimeError("untrusted CA reached application handler")
                    if "unexpected-second-frame" in events:
                        raise RuntimeError("native panel sent a second application frame")
                    print(f"PASS native panel {mode}: {events}; capture wall time {time.monotonic()-started:.1f}s",flush=True)
                finally:
                    server.shutdown(); worker.join(timeout=3)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--desktop",required=True,type=lambda v:Path(v).resolve(strict=True))
    p.add_argument("--vulkan-icd",required=True,type=lambda v:Path(v).resolve(strict=True))
    args=p.parse_args()
    probe(args.desktop,args.vulkan_icd)
