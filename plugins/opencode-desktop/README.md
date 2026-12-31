# Delegrove for OpenCode Desktop (experimental)

This first native panel is a **browser launcher**, not a native transcript
client. Enter your deployment's HTTPS DNS origin, then an optional Delegrove
session UUID or a copied Session link. The launcher opens the matching page
in your system browser, where normal OIDC sign-in and current team/owner checks
still apply. If the link belongs to another team, choose the correct team
explicitly. A guessed identifier never grants access.

The plugin requests no capabilities; it has no network client, clipboard
read, filesystem or subprocess access. It stores only the normalized HTTPS
origin on explicit open, not the session link or any credential. A session
field is ephemeral. Plain HTTP, arbitrary external URLs, userinfo, paths,
query strings, and foreign origins are rejected. Use a valid HTTPS DNS name
for the deployment; raw IP addresses are intentionally not supported in this
initial implementation. System browser opening remains subject to OpenCode's
own active-session external URL policy.

The GUI plugin contract is experimental; use OpenCode Desktop 2.7.0 and
contract 1.22 for development qualification. From a repository checkout,
developer testing can open the package directory with Desktop's documented
`--plugin-dir` option. This is a local development package, not a published
or signed plugin installation; ordinary package trust and permissions still
apply.

```sh
node --test plugins/opencode-desktop/destination.test.mjs
python3 plugins/opencode-desktop/smoke.py \
  --desktop /path/to/pinned/opencode --vulkan-icd /path/to/lavapipe.json
```

The smoke uses the official pinned Linux amd64 Desktop release executable,
a fresh HOME/XDG tree, and the actual native headless input scripting. It
opens the titlebar panel, types a matching owner link and a foreign-origin
link, and asserts the real launch button is enabled/disabled accordingly.
It does not launch a system browser or test live logins. Actual scoped browser
navigation is qualified separately in the backend owner browser fixture.

Next: native read-only, bounded transcript replay after a separate desktop
authentication design. The browser remains the proven SSE client, and no
raw agent server should be exposed. A future native client must use a
short-lived scoped credential, explicit user sign-in, current authorization,
cursor/replay gap handling, and clear content upon revocation or logout.
