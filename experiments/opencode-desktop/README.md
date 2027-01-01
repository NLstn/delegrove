# OpenCode Desktop integration qualification (#143)

These disposable compatibility and owner-pairing experiments qualify the
experimental Delegrove plugin; they are not a production deployment or
release artifact. They do not connect to a real user, repository, model or
OpenCode server.

## Run the probe

Use the Linux amd64 executable from OpenCode Desktop 2.7.0 (desktop
GUI contract 1.22). Extract the official
[release package](https://github.com/anomalyco/opencode/releases/tag/v2.7.0)
to a private test directory, without installing it into the system.
Package SHA-256:
`91dabb70d54d4887b5c7f693d7dcdf5ecae32eb41dcb1ee5bc9e5fbbcd4bfc77`.
The probe verifies the extracted executable's SHA-256. It requires Python
3.11+ and a working graphics adapter; use a local software Vulkan ICD on
a headless Linux machine if necessary.

```sh
python3 experiments/opencode-desktop/probe.py \
  --desktop /absolute/path/to/extracted/usr/bin/opencode \
  --vulkan-icd /absolute/path/to/test-lavapipe-icd.json
```

The optional ICD is provided by the operator. On machines with an existing
working Vulkan adapter omit that argument. This probe uses a temporary
HOME and XDG directories, no inherited credentials or real user profile,
and a short-lived HTTP server bound only to 127.0.0.1. The developer-only
`--plugin-dir` option is for these disposable probes; it is not the
normal installed-plugin approval path or a privilege-separation test.

## Actual result

On December 31, 2026, the real pinned Desktop executable was run on Linux
using Mesa's software Vulkan adapter. The manifest, panel and command
registered, and the native element tree included the title bar control.
The independent loopback server emitted two SSE frames two seconds apart,
then held the connection open for another two seconds. The native
`Http.FetchAsync` Promise delivered both frames only once the server
closed the response. Two reproducible runs observed 4.006–4.008 seconds from
the first frame to receipt, and 0.003–0.005 seconds from close to receipt.
These are transport observations, not a Delegrove performance benchmark.

See the pinned
[Desktop API reference](https://github.com/anomalyco/opencode/blob/v2.7.0/packages/desktop/crates/opencode-plugin-spec/docs/api.md)
and [GUI plugin guide](https://opencode.ai/docs/build/plugins/gui/).
The HTTP service returns a completed response rather than an incremental
SSE interface; WebSocket is a separate host capability.

## Integration decision

1. First use a user-initiated browser launcher for the existing Delegrove
   dashboard and authorized conversation. Conventional OIDC login stays
   in the system browser; do not copy browser cookies or embed a provider's
   login form. A specific session deep link must resolve only after the
   browser authorizes the user and team, and must not auto-select a foreign
   session or place credentials or prompts in the URL.
2. A native panel can request bounded replay pages starting at the last
   sequence, with the same current owner/scope checks and explicit gap
   handling. Pause polling when hidden, bound concurrency, back off on
   failure, and clear all private state on expiry, logout or revocation.
   Do not treat the buffered HTTP request as a live SSE consumer. A new
   WebSocket endpoint should be considered only if the product needs
   lower latency than bounded replay.
3. Before native API access, design and qualify an explicit desktop
   public-client flow through the organization's OIDC setup (e.g. PKCE
   and a safe system-browser redirect, or a supported device flow).
   Do not transfer a browser session cookie, raw runner credential, OAuth
   client secret, or provider PAT into the plugin. Native credentials
   must be narrowly scoped, short-lived, and checked for current
   authorization and revocation. Test two distinct synthetic owners and
   replay/clear-on-revocation before enabling the native view.
4. Submissions, follow-ups, approvals, cancellation and resume must call
   the same existing Delegrove control-plane owner APIs. Do not mount
   a runner's server as an OpenCode Desktop server or expose its private
   API directly. Package the plugin independently from the pinned runner
   CLI and do not claim token-level chat support absent an explicit
   end-to-end implementation.

The initial probe proves the GUI extension mechanism and transport behavior.
The later native panel and same-origin browser qualification below exercise
synthetic owner chat; ordinary desktop packaging and installed ingress remain separate product
acceptance gates; see the Linux ordinary-consent probe below.

## Incremental WebSocket and redirect qualification

The same pinned Desktop executable also supports real incremental WebSocket
messages. Run the independent, dummy-marker-only loopback probes:

```sh
python3 experiments/opencode-desktop/redirect_probe.py --desktop /path/to/opencode --vulkan-icd /path/to/lvp.json
python3 experiments/opencode-desktop/websocket_probe.py --desktop /path/to/opencode --vulkan-icd /path/to/lvp.json
```

Two actual headless runs observed:

| Test | Result |
| --- | --- |
| HTTP GET 302: same origin, another port, or another loopback hostname | Followed, final 204; dummy Authorization header absent at target |
| HTTP POST 307/308: another port | Failed with status 0; target not contacted |
| WebSocket frames sent two seconds apart | Each received before the next frame/close; observed receipt lag 0.498/0.618 s and 0.358/0.283 s |
| WebSocket upgrade 302 to another port | Error event, no destination contact, no forwarded dummy header |

Two additional native runs also used a temporary, untrusted self-signed certificate
with an exact loopback IP SAN. Desktop rejected the WSS handshake before
any application request or dummy Authorization header reached the TLS server.
The same runs retained incremental WebSocket delivery (0.420/0.677 s and
0.323/0.035 s witnessed receipt lag) and rejected the upgrade redirect.
The probe requires OpenSSL to make that disposable certificate, pins TLS
1.2 as the fixture minimum, and checks a positive modern-TLS HEAD request
with the certificate trusted only in a separate Python client. Native Desktop
still receives no trust override. The probe does not change any trust store.

These are pinned-host, synthetic loopback observations, not a production TLS
or platform-wide guarantee. HTTP FetchAsync does not expose a documented
redirect policy or final response URL, so do not treat a buffered HTTP
response as origin-attested solely because it returned 200. Native WebSocket
is the preferred eventual incremental read-only transport: requalify each
host version and test TLS/reverse-proxy behavior before any real credentials
or enterprise deployment. The existing browser SSE endpoint remains
unchanged. No real user credentials, account state, provider or private
repository were involved.

The native client must use the authorized Delegrove API; never proxy the
OpenCode runner or expose its server token.

## Native panel over trusted disposable TLS

`panel_probe.py` drives the actual panel and a short-lived synthetic WSS
server. The pinned Desktop host's rustls-native-certs loader accepts a CA PEM
through the isolated child process's `SSL_CERT_FILE` environment; a negative
run omits it. The fixture uses localhost with an exact DNS SAN, no global
trust changes, and checks the raw wire request contains no cookie or
Authorization header. It proves actual rendering before/after synthetic
approval, comparison code clearing, explicit disconnect, changed target,
revocation, retention gap and certificate rejection. Separately, the actual
Chromium/managed PostgreSQL qualification uses the real browser approval
adapter and signed private replay. Neither enables the route in a production
deployment.

The optional combined Go race fixture additionally drives this exact native
panel against the real test gateway and opens the generated challenge in
same-origin disposable Chromium. Use the managed PostgreSQL fixture and
build the frontend first:

```sh
DELEGROVE_TEST_DESKTOP=/path/to/pinned/opencode \
DELEGROVE_TEST_DESKTOP_ICD=/path/to/lavapipe.json \
DELEGROVE_TEST_CHROME=/path/to/pinned/chrome-headless-shell \
DELEGROVE_TEST_POSTGRES=postgres://disposable-test-database \
go test -race -v ./internal/auth -run '^TestDesktopPairingPostgreSQL$' -count=1
```

Run from `backend`. Only a disposable database and fixture logins are valid.
The actual native source and TLS gateway are unmodified; a test-only first
frame witness provides the synthetic challenge to the browser driver in
memory. Foreign review is denied; owner review and comparison entry permit
the actual native reply, and exit retires the pairing and returns capacity.

## Ordinary local package discovery and consent

`installed_probe.py` builds the same byte-identical GUI-only zip twice,
checks the four runtime members against the reviewed sources, and extracts
it only inside a fresh Linux profile. It uses the official pinned host's
[`RUNE_DIRS_ROOT` / `--harness-writes` facility](https://github.com/anomalyco/opencode/blob/v2.7.0/packages/desktop/apps/desktop/src/app.rs)
so ordinary installed discovery and real consent persistence occur inside
the test root, **without** `--plugin-dir` or manually writing trust records.
The separately hash-verified CLI bundled in the same 2.7.0 package serves
one empty native session on loopback with isolated HOME/XDG directories and
an ephemeral local password. No prompt or provider request is submitted.
The test uses the real native session view, not an actual user's app.

The actual host's installed-plugin consent screen lists only network
capability. Not now leaves the plugin inactive; explicit Enable saves the
content-bound trust record, then a new process loads the approved package.
An explicit Connect sends precisely one pairing frame over the synthetic
TLS connection and displays a completed reply. Another new process opens
the panel without a consent click: the exact HTTPS origin survives, but no
private session ID, comparison code, replay content, or automatic reconnect
is restored. A read-only query of only the disposable plugin's actual
SQLite namespace confirms that its sole stored value is that origin. The
separate content-bound trust record is present. Changing only a test copy's
source causes a new consent prompt and no network request.

This qualification requires the full extracted Linux release package (the
CLI must remain at its packaged path next to the executable's `usr` tree).
It uses the supported rooted headless write harness, not a real window or
OS-browser launch. macOS/Windows ordinary installation, real GUI restart,
and the actual native client connected to an installed Delegrove cluster
remain unqualified. Never use the rooted write harness with a real profile
or provider. No real credentials, marketplace or registry were used.
