# Delegrove for OpenCode Desktop (experimental)

Enter your deployment's HTTPS DNS origin, then an optional Delegrove session
UUID or a copied Session link. The launcher opens the matching web dashboard
in your system browser, where normal OIDC sign-in and current team/owner checks
still apply. A guessed identifier never grants access.

The experimental **Connect read-only chat** button requests the network
capability and opens one WSS connection to the exact selected HTTPS origin.
Compare the displayed eight-digit code in the signed-in system browser,
select the correct team, review the exact session/execution and explicitly
approve. Completed assistant responses appear in Desktop. No local runner
access, third-party credentials, cookies, commands, tool data or provider
secrets are transferred. Follow-ups, permissions and other mutations remain
in the browser. Closing or changing the panel's session, expiry, loss of
authorization, or disconnect clears the local display. Only the normalized
HTTPS origin is persisted after explicit interaction.

**The native API is still dormant in normal deployments.** This package is
for development qualification, not an available production feature. The
active connection is bounded to at most 15 minutes and the original browser
login expiry. Reconnect still requires fresh approval; multi-replica ingress
and a seamless reconnect are separate gates.
Plain HTTP, arbitrary external URLs, userinfo, paths, query strings, and
foreign origins are rejected. Raw IP addresses are intentionally not supported.
System browser opening remains subject to OpenCode's URL policy.

The GUI plugin contract is experimental; use OpenCode Desktop 2.7.0 and
contract 1.22 for development qualification. From a repository checkout,
developer testing can open the package directory with Desktop's documented
`--plugin-dir` option. This is a local development package, not a published
or signed plugin installation; ordinary package trust and permissions still
apply.

For the pinned Linux Desktop host, build a deterministic GUI-only archive:

```sh
python3 plugins/opencode-desktop/package.py --output /path/to/empty/output
```

The archive contains only `delegrove/plugin.toml` and the three runtime
TypeScript files. In a disposable Linux profile, extract that folder under
`$XDG_DATA_HOME/rune-opencode/plugins` (the default data base on Linux is
`~/.local/share`). Do not overwrite an existing plugin without checking
its version and provenance. On launch, the host displays the plugin and its
single network capability; select Enable only after reviewing the source.
Not now leaves it inactive. No `--plugin-dir` flag, trust override, package
publish, login credentials, or installation script are required to test that
path. This is a local development archive, not a released package; ordinary
installation on macOS and Windows remains unqualified.

```sh
node --test plugins/opencode-desktop/*.test.mjs
python3 plugins/opencode-desktop/smoke.py \
  --desktop /path/to/pinned/opencode --vulkan-icd /path/to/lavapipe.json
python3 experiments/opencode-desktop/panel_probe.py \
  --desktop /path/to/pinned/opencode --vulkan-icd /path/to/lavapipe.json
python3 experiments/opencode-desktop/installed_probe.py \
  --desktop /path/to/pinned/opencode --vulkan-icd /path/to/lavapipe.json
```

The smoke uses the official pinned Linux amd64 executable, a fresh HOME/XDG
tree and actual native headless input. The WSS probe creates a temporary CA
trusted by that child process only. It separately observes the challenge,
authorized synthetic reply, explicit disconnect, changed scope, revocation,
retention gap and rejection of an untrusted certificate. It never uses real
credentials or modifies a trust store. The real browser approval UI and exact native executable have also passed
a combined same-origin TLS gateway fixture with disposable PostgreSQL,
two fixture OIDC logins, signed replay and cleanup. The disposable Helm
deployment separately passed the same native wire protocol with a Go
WebSocket client, including signed replay, foreign-owner denial, shared
browser stream capacity and revocation cleanup. Production ingress and a
native Desktop application connected to a deployed cluster remain
unqualified. The installed package probe verifies ordinary Linux host discovery, actual
consent, and synthetic WSS rendering without developer trust bypass. The
pinned host's rooted write harness and bundled local CLI also verify a fresh
process loads only the content-approved plugin and saved HTTPS origin. A
read-only SQLite check confirms no conversation/session/code is stored in
its plugin namespace; altered package content requires new consent. This
uses an empty disposable local session, not a real workstation. Ordinary
real-window restart and OS-browser launch remain unqualified.
