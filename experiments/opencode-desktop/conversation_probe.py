"""Run the exact dormant conversation reducer in the pinned native plugin host."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from probe import SHA256, MANIFEST, host_env, launch, plugin

REDUCER = Path(__file__).resolve().parents[2] / "plugins/opencode-desktop/conversation.ts"
SOURCE = """import plugin from "@opencode/plugin"
import {newConversation,pairingRequest,receiveConversation,closeConversation,utf8Size} from "./conversation"
const session="80000000-0000-4000-8000-000000000001"
const execution="80000000-0000-4000-8000-000000000002"
const challenge="80000000-0000-4000-8000-000000000003"
export default plugin.defineWindow((ctx)=>{
  const f=(body)=>JSON.stringify({version:1,...body})
  let s=newConversation(session)
  if(pairingRequest(s)!==f({type:"pair",sessionId:session,after:0}))throw new Error("pairing request")
  s=receiveConversation(s,f({type:"challenge",challengeId:challenge,code:"12345678",expiresIn:300}))
  if(s.status!=="challenge"||s.code!=="12345678")throw new Error("challenge state")
  s=receiveConversation(s,f({type:"approved",sessionId:session,executionId:execution,expiresIn:900}))
  if(s.status!=="approved"||s.code!==undefined)throw new Error("approval state")
  const reply=(after,seq)=>f({type:"replay",sessionId:session,executionId:execution,after,page:{replayFloor:0,lastSequence:seq,gap:false,items:[{sequence:seq,kind:"assistant.completed",text:"synthetic reply",redacted:false}]}})
  s=receiveConversation(s,reply(0,1))
  s=receiveConversation(s,reply(1,2))
  if(s.status!=="approved"||s.after!==2||s.replies.length!==2||utf8Size("aä🎸")!==7)throw new Error("ordered replay")
  const bad=receiveConversation(s,reply(0,1))
  if(bad.status!=="closed"||bad.replies.length!==0||closeConversation(s).after!==0)throw new Error("clear state")
  ctx.AddTitlebarItem({id:"native-conversation-proof",alwaysInTitlebar:true,
    show:()=>({label:"Native conversation proof"}),run:()=>{}})
})
"""


def probe(binary, icd):
    with binary.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
            raise ValueError("use the pinned Linux amd64 executable")
    with tempfile.TemporaryDirectory(prefix="delegrove-native-reducer-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = host_env(home, icd)
        target = plugin(root, "reducer", MANIFEST, SOURCE)
        (target / "conversation.ts").write_bytes(REDUCER.read_bytes())
        tree = root / "tree.json"
        result = launch(binary, env, target, tree, "--at", "3")
        if "plugin delegrove-probe: Error" in result.stdout + result.stderr:
            raise RuntimeError("native reducer plugin error")
        els = json.loads(tree.read_text(encoding="utf-8"))["elements"]
        if not any(e.get("label") == "Native conversation proof" and e.get("role") == "button" for e in els):
            raise RuntimeError("native reducer did not reach proof")
    print("PASS actual native reducer: exact approval, ordered replay, duplicate denial and clearing")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--vulkan-icd", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    probe(args.desktop, args.vulkan_icd)
