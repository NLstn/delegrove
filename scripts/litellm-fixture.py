import json, sys, time, uuid, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        if (
            self.path != "/v1/chat/completions"
            or self.headers.get("Authorization") != "Bearer sk-synthetic-upstream-only"
        ):
            self.send_error(403)
            return
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        request_id = "chatcmpl-fixture-" + uuid.uuid4().hex
        # Only synthetic requests. Never call a model or external provider.
        if not req.get("stream"):
            out = json.dumps(
                {
                    "id": request_id,
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": "gpt-4o-mini",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "Synthetic title",
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 15,
                        "completion_tokens": 8,
                        "total_tokens": 23,
                    },
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        tool_result = any(m.get("role") == "tool" for m in req.get("messages", []))
        tools = [
            x["function"]
            for x in req.get("tools", [])
            if x.get("function", {}).get("name") == "read"
        ]
        if tools and not tool_result:
            # The path is fixed within the disposable OpenCode fixture directory.
            path = (
                os.environ.get(
                    "DELEGROVE_TEST_OPENCODE_WORK", "/tmp/dg-llm-fixture/opencode-work"
                )
                + "/marker.txt"
            )
            props = tools[0]["parameters"]["properties"]
            arg = json.dumps({("filePath" if "filePath" in props else "path"): path})
            chunks = [
                (
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_fixture",
                                "type": "function",
                                "function": {"name": "read", "arguments": arg},
                            }
                        ],
                    },
                    None,
                ),
                ({}, "tool_calls"),
            ]
        else:
            if tool_result and not any(
                "DELEGROVE_SYNTHETIC_MARKER" in str(m.get("content"))
                for m in req["messages"]
                if m.get("role") == "tool"
            ):
                self.send_error(400)
                return
            msg = (
                "Synthetic tool result verified."
                if tool_result
                else "Synthetic response"
            )
            chunks = [({"role": "assistant", "content": msg}, None), ({}, "stop")]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if any(
            "Synthetic cancellation" in str(m.get("content"))
            for m in req.get("messages", [])
        ):
            try:
                for _ in range(40):
                    obj = {
                        "id": request_id,
                        "object": "chat.completion.chunk",
                        "created": int(time.time()),
                        "model": "gpt-4o-mini",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": "waiting "},
                                "finish_reason": None,
                            }
                        ],
                    }
                    self.wfile.write(("data: " + json.dumps(obj) + "\n\n").encode())
                    self.wfile.flush()
                    time.sleep(0.25)
            except (BrokenPipeError, ConnectionResetError):
                return
            return
        for delta, finish in chunks:
            obj = {
                "id": request_id,
                "object": "chat.completion.chunk",
                "created": int(time.time()),
                "model": "gpt-4o-mini",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            self.wfile.write(("data: " + json.dumps(obj) + "\n\n").encode())
            self.wfile.flush()
        usage = {
            "id": request_id,
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": "gpt-4o-mini",
            "choices": [],
            "usage": {"prompt_tokens": 15, "completion_tokens": 8, "total_tokens": 23},
        }
        self.wfile.write(
            ("data: " + json.dumps(usage) + "\n\ndata: [DONE]\n\n").encode()
        )
        self.wfile.flush()


def serve_provider():
    ThreadingHTTPServer(
        ("127.0.0.1", int(os.environ["DG_FIXTURE_PROVIDER_PORT"])), Provider
    ).serve_forever()


# Disposable LiteLLM fixture helpers. Never contact an existing gateway or model.
import ssl, urllib.request, urllib.error, urllib.parse, pathlib, psycopg


def db_fixture(create):
    root = pathlib.Path(os.environ["DG_FIXTURE_DIR"])
    base = os.environ["DELEGROVE_TEST_POSTGRES"]
    u = urllib.parse.urlsplit(base)
    if (
        u.scheme not in ("postgres", "postgresql")
        or u.hostname not in ("127.0.0.1", "localhost", "::1")
        or u.path not in ("/delegrove_test", "/postgres")
    ):
        raise RuntimeError("fixture requires explicit disposable loopback PostgreSQL")
    namefile = root / "db.name"
    if create:
        name = "delegrove_litellm_" + uuid.uuid4().hex
        with psycopg.connect(base, autocommit=True) as db:
            db.execute(
                psycopg.sql.SQL("CREATE DATABASE {}").format(
                    psycopg.sql.Identifier(name)
                )
            )
        namefile.write_text(name)
        out = urllib.parse.urlunsplit(
            (u.scheme, u.netloc, "/" + name, u.query, u.fragment)
        )
        path = root / "db.url"
        path.write_text(out)
        path.chmod(0o600)
    elif namefile.exists():
        name = namefile.read_text()
        if (
            not name.startswith("delegrove_litellm_")
            or len(name) != len("delegrove_litellm_") + 32
            or any(
                c not in "0123456789abcdef" for c in name[len("delegrove_litellm_") :]
            )
        ):
            raise RuntimeError("invalid fixture database identity")
        with psycopg.connect(base, autocommit=True) as db:
            db.execute(
                psycopg.sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    psycopg.sql.Identifier(name)
                )
            )


def provision():
    root = pathlib.Path(os.environ["DG_FIXTURE_DIR"])
    ctx = ssl.create_default_context(cafile=str(root / "tls.crt"))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
    )
    url = os.environ["DELEGROVE_TEST_LITELLM_ADDR"]
    master = (root / "master.tmp").read_text()

    def request(path, body=None, key=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            url + path,
            data=data,
            headers={
                "Authorization": "Bearer " + (key or master),
                "Content-Type": "application/json",
            },
        )
        try:
            with opener.open(req, timeout=10) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                d = json.load(e)
                typ = d.get("error", {}).get("type", "unknown")
            except:
                typ = "unknown"
            raise RuntimeError(f"{path} fixture HTTP {e.code} {typ}") from None

    for user, team in [("alice-upstream", "alpha"), ("bob-upstream", "beta")]:
        request("/team/new", {"team_id": team, "models": ["gateway-small"]})
        request(
            "/user/new",
            {"user_id": user, "user_role": "internal_user", "auto_create_key": False},
        )
        request(
            "/team/member_add",
            {"team_id": team, "member": {"user_id": user, "role": "user"}},
        )
    keys = {}
    for label, user, team, extra in [
        ("alice", "alice-upstream", "alpha", {}),
        ("bob", "bob-upstream", "beta", {}),
        ("throttled", "alice-upstream", "alpha", {"rpm_limit": 1}),
        ("budget", "alice-upstream", "alpha", {"max_budget": 0.000001, "spend": 1.0}),
    ]:
        payload = {
            "user_id": user,
            "team_id": team,
            "models": ["gateway-small"],
            "key_alias": "fixture-" + label + "-" + uuid.uuid4().hex[:8],
            **extra,
        }
        r = request("/key/generate", payload)
        keys[label] = r["key"]
        info = request("/key/info", key=keys[label])["info"]
        if (
            info.get("user_id") != user
            or info.get("team_id") != team
            or info.get("status") != "active"
        ):
            raise RuntimeError("fixture key ownership mismatch")
        if label == "budget":
            # If generation ignored spend, update the throwaway key only.
            if info.get("spend", 0) < 1:
                request("/key/update", {"key": keys[label], "spend": 1.0})
    p = root / "keys.json"
    p.write_text(json.dumps(keys))
    p.chmod(0o600)
    print("Fixture virtual keys provisioned; raw values not printed.")


def verify():
    root = pathlib.Path(os.environ["DG_FIXTURE_DIR"])
    exp = json.loads((root / "receipts.json").read_text())
    for _ in range(60):
        with psycopg.connect(os.environ["DATABASE_URL"]) as d:
            missing = []
            for x in exp:
                row = d.execute(
                    'SELECT "user",team_id,metadata FROM "LiteLLM_SpendLogs" WHERE metadata->>\'litellm_call_id\'=%s',
                    (x["callId"],),
                ).fetchall()
                if not row:
                    missing.append(x["callId"])
                    continue
                if len(row) != 1:
                    raise RuntimeError("duplicate actual gateway spend log for call ID")
                user, team, meta = row[0]
                if isinstance(meta, str):
                    meta = json.loads(meta)
                stamp = meta.get("spend_logs_metadata", {})
                if (
                    user != x["user"]
                    or team != x["team"]
                    or meta.get("user_api_key_user_id") != x["user"]
                    or meta.get("user_api_key_team_id") != x["team"]
                    or stamp.get("delegrove_execution") != x["execution"]
                ):
                    raise RuntimeError(
                        "gateway attribution or execution metadata mismatch"
                    )
            if not missing:
                print(
                    f"Actual LiteLLM spend logs: {len(exp)} distinct caller IDs matched both user/team and Delegrove execution metadata."
                )
                break
        time.sleep(1)
    else:
        raise RuntimeError(f"{len(missing)} expected gateway spend logs not visible")


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "provider":
        serve_provider()
    elif action == "create-db":
        db_fixture(True)
    elif action == "drop-db":
        db_fixture(False)
    elif action == "provision":
        provision()
    elif action == "verify":
        verify()
    else:
        raise RuntimeError("unknown fixture operation")
