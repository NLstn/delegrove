# OpenCode Desktop: proposed read-only native conversation boundary

Status: design/qualification, not an enabled capability. Follow-up to #143.
The browser launcher is an intentionally separate, capability-free first
step. The native Desktop 2.7.0 host has now demonstrated incremental
WebSocket delivery and rejection of a synthetic upgrade redirect; its HTTP
client buffers SSE. None of those tests grant native access to an actual
account.

## Options and recommendation

Use the system browser to authenticate, as in
[RFC 8252](https://www.rfc-editor.org/rfc/rfc8252). Do not ask a plugin to
collect an identity-provider password, copy browser cookies, use an embedded
provider login, or hold the existing confidential OIDC client's secret.

A normally registered public native OAuth client using authorization code
and PKCE is the conventional choice when the platform supports a secure
redirect back into the app. A provider device authorization grant is another
option (see [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)), but the
existing browser OIDC login is not presently a public native client or
resource-server token contract. Adding a broadly scoped provider token would
also not inherit the existing Delegrove session/owner revocation boundary.

For the first read-only native experiment, use a browser-approved,
connection-scoped handoff inspired by device authorization: one explicit
session, one short-lived socket, no transferable browser cookie or provider
token and no reusable desktop credential. This is a proposed Delegrove
pairing protocol, **not** an implementation of the OAuth device grant.
A fresh browser approval after transport loss is acceptable in the initial
qualification. A seamless reconnect credential must be a separate reviewed
change, not an exception to login or owner checks.

## Proposed flow

1. User explicitly opens the native conversation for a known session link
   using a configured HTTPS deployment origin. Connect only to that
   deployment's exact WSS route; no raw runner or arbitrary redirect.
2. Before authentication, the WebSocket server accepts only a rigid,
   bounded pairing request containing an opaque session UUID. There is no
   query about whether a session exists, no private data, and no mutations.
   Rate-limit before upgrade, cap pending connections per process and
   installation, enforce brief expiry and strict message limits. An
   unpredictable challenge identifies the pending socket; a separate
   human-verifiable code is shown in the plugin. Neither is a bearer for
   application APIs.
3. The plugin opens the configured deployment's system-browser verification
   page. The pending challenge identifier can travel in a fragment, not a
   query or access log. Sign in through the existing OIDC browser flow.
   The browser shows the actual authorized session and selected team,
   current account, requested read-only permission, short expiry and code
   confirmation; require the user to type/compare the code and deliberately
   approve. Never auto-approve, trust an account/team from the plugin or
   disclose a foreign session. Use one-time pending state, exact CSRF and
   current ownership checks, a restricted number of code attempts and
   bounded lifetime. Reject arbitrary redirects and duplicate decisions.
4. Approval binds the pending challenge to the original API process/socket,
   exact current browser login and its account version, team, session and
   execution binding. Keep a private, narrowly classified state record with
   atomic approval/redemption, short expiry, no clear-text credential or
   transcript, no public OData entity and no worker grant. The socket alone
   can claim its approval. A second connection cannot redeem the same
   challenge. Cross-replica handling must use the same durable state, not
   silently select a different socket.
5. The trusted API gateway reuses the typed owner replay projection and
   private signed management client. It must not impersonate a browser
   cookie, provide a generic proxy, accept caller-supplied owner/fence or
   forward raw OpenCode protocol. Resolve the exact most recent authorized
   execution using the existing ownership/current membership checks. Check
   the original management login and scope before each private replay and
   after the result, immediately before sending it. Revocation, expiry,
   current execution change or uncertain authorization closes the socket
   and erases the visible transcript. Do not silently switch executions.
6. Send bounded, typed journal pages and explicit replay gaps. Respect
   existing owner stream capacity (share the budget with SSE, not an extra
   unbounded path), backpressure, write deadlines, bounded lifetime,
   cancellation and server restart. Display only projected content; no raw
   provider/tool secrets or unbounded server output. A completed response
   event is not a token-level live assistant stream. The plugin deduplicates
   exact journal cursors, clears on close/hide, and displays a clear
   reconnect/re-pair prompt instead of retaining a previous user's transcript.

No native follow-up, approval, suspend/resume, cancel, download, source access
or publication in this initial scope. Browser workflows remain available.
Each future native mutation needs its own typed action and explicit current
authorization, not a broader "desktop token".

## Dormant managed pairing state

Managed schema revision 34 adds the private API-owned
`desktop_pairing_attempts` table. It has no OData registration, and the
preview worker, workspace worker/control, publication and audit identities
must have no grants on it. The API's future pairing adapter requires only
SELECT/INSERT/UPDATE/DELETE on this table in addition to the existing
browser-login and owner-scope access it already uses. No runtime handler or
WebSocket route is mounted by this change.

The internal repository is PostgreSQL-only. A pending attempt contains an
opaque random challenge, requested session/cursor, salted eight-digit
comparison-code digest, SHA-256 digest of an independent 256-bit socket proof
held only by the API process, and a DB-clock five-minute expiry. The short
code is not a bearer credential; even its digest or the challenge ID cannot
authorize socket redemption. The browser's actual current authenticated
login, selected team, authorized owner session and latest interactive
workspace execution are checked before testing the code. Limit five
comparisons to that authenticated owner. An installation-wide advisory lock
caps the table at 64 active/retained attempts across API replicas. Expired
ephemeral rows alone can be removed in a bounded batch. This cap is not a
substitute for a pre-upgrade rate/connection limit at the eventual handler.

Approval and one-use socket claim use the access-policy lock and row lock.
The authenticated preview returns only the owner-visible title, exact session/
execution, expiry and opaque review digest. Approval recomputes that digest
under the same lock, bound to the exact original login, scope, epoch, latest
execution/fence, title and cursor; changed review context must be reviewed again.
The resulting private binding includes original management login identity,
account version, owner/team access epoch, exact session/execution/fence and
installation binding. Every subsequent check must prove the original browser
login, current effective membership (including DB-clock managed expiry),
unchanged access epoch, exact latest execution and same process-held socket
proof. A revoke/regrant or logout followed by new login cannot revive the
old pairing. Cancellation removes only the proof-matching ephemeral row;
loss of a process/socket leaves at most five minutes of nonredeemable
state. The offline restored-clone quarantine also retires these ephemeral
records, without touching runtime grants, journal, replay or cleanup proof.

The isolated browser approval handler accepts only bounded POST bodies, exact
origin/canonical team and current OIDC cookie. It is not mounted.

The dormant socket gateway uses the pinned
[coder/websocket 1.8.17](https://github.com/coder/websocket/releases/tag/v1.8.17),
which includes the fix for the published
[handshake allocation advisory](https://github.com/coder/websocket/security/advisories/GHSA-33vc-2298-wqj8).
It requires direct trusted TLS 1.2+, exact configured Host/path/subprotocol,
no cookie, Authorization or Origin header, bounded handshake headers,
disabled compression, a single canonical first frame, and a process-wide
rate/concurrency gate before upgrade. Another application frame or disconnect
cancels the socket; no generic request forwarding. The original process
proof is never sent. The pending socket polls only its own proof-matching
state without taking the access-policy lock. After approval, it shares the
existing owner stream gate with SSE, calls only the signed typed private
replay client, and rechecks the exact stored binding and current authorization
after the result. It bounds pending and active lifetime, page count, message
size and write time. It does not retain the transcript. A close retires the
ephemeral pairing row if possible; expiry and lost process proof are the
additional fail-closed boundary, not a workload cleanup receipt.

Actual disposable PostgreSQL/TLS tests use two independent narrow API role
pools, the existing fixture OIDC login/CSRF path and actual signed private
management verifier/client. They prove shared owner capacity, successful
projected replay, a held reply denied after revocation, rejection of second
application frames and cleanup. This is not a request path enabled by any
normal deployment. A dormant client-side reducer now also runs in actual
pinned Desktop 2.7.0 (ordered projected replies, strict scope and cursor,
malformed/duplicate frame denial, explicit retention gap and clearing on
revocation/close). Bounded local display trims with an explicit marker;
a new connection starts at cursor zero after fresh consent. The
initial capability-free launcher was qualified before connecting the native
panel; the current local panel and same-origin qualification are described
below. Before mounting, qualify the installed trusted TLS path (no arbitrary
forwarded-header assertion), ingress rate/HTTP header limits and usable
bounded reconnect. Reconnect still requires intentional fresh approval.

## Qualification gates before enabling any native transcript

- Two synthetic OIDC accounts and multiple teams through the actual API
  gateway and native client. Another account/team, an unauthenticated
  connection or a guessed UUID sees no metadata or output.
- Challenge expiry, one-use redemption under contention, wrong code,
  cross-socket replay, stale login, duplicate/racing approval, cancelled
  pending connection, login changed, unauthorized session and lost reply.
  Use managed PostgreSQL and actual multi-replica fixture; no real records.
- Exact original browser logout, suspension, membership expiry/removal,
  active execution change and post-private-read revocation with held
  response; prove no new bytes after the final check. No bypass of existing
  role or management signature checks. Browser SSE capacity and controls
  continue to work under simultaneous native traffic.
- Real WSS through a disposable TLS reverse proxy, browser cross-origin
  handshake/replay rejection, no redirect, no protocol downgrade, limits
  on preapproval and approved sockets, frames, queued bytes and writes,
  and cleanup during server/connection loss.
- Actual pinned OpenCode Desktop native panel receives independent events
  incrementally, deduplicates a reconnect replay, reports a retention gap,
  and clears the old display on revocation/logout/device close. Initial
  reconnect requires a new browser confirmation. No cookie import, secrets
  in settings, token in URL, remote plugin execution capability or
  arbitrary external links.

Production dispatch, private repository access and real provider usage
remain disabled for all of this qualification.

## Native panel and browser approval proof

The experimental panel now connects only on explicit user action, using the
normalized selected origin plus the fixed WSS path and subprotocol. It sends
one pairing frame, renders the comparison code and opens a browser URL with
only the opaque challenge fragment. The code is entered manually in the
signed-in browser. The browser previews only after explicit review, requires
the selected team, shows exact session/execution/title and accepts only the
typed eight-digit code and stale-review digest in its same-origin POST. A
short-lived one-time same-tab challenge navigation intent can survive OIDC
redirect; it never stores the code or digest. No route is enabled normally.

Actual pinned Desktop 2.7.0 native UI qualified a synthetic trusted WSS
connection: challenge visible before approval; completed projected response
visible after approval; code removed; disconnect, changed session, revoked
connection and explicit gap clear content; an untrusted certificate never
reaches the handler. Trust uses a disposable, process-specific
`SSL_CERT_FILE`, supported by the host's pinned
[net-trust implementation](https://github.com/anomalyco/opencode/blob/v2.7.0/packages/desktop/crates/net-trust/src/lib.rs)
and [rustls-native-certs 0.8.5](https://docs.rs/rustls-native-certs/0.8.5/rustls_native_certs/fn.load_native_certs.html).
No OS trust store was modified. The test server's approval is synthetic;
it is not a browser-authorization proof.

Separately, actual Chromium used the compiled dashboard, real scoped
browser approval handler and two fixture OIDC login cookies in the real
PostgreSQL race test. The foreign account received a generic denial and
no session details; the owner explicitly reviewed the exact target and typed
the code, after which the real TLS socket received signed projected output.
Revoking membership during a held private response still prevented delivery.
No automatic approval or provider credentials. This uses a Go socket client,
not the native executable; one combined native/browser product qualification
and trusted ingress remain necessary. Fresh approval after every short
connection is not acceptable as a normal chat experience: qualify a longer
bounded, revocation-checked active connection before a pilot, and separately
consider a narrowly scoped reconnect design without copying browser cookies.

## Bounded active window

Pending challenge remains five minutes and its deadline is not extended by
browser approval. Only the exact original socket's successful atomic one-use
claim may establish an active deadline up to 15 minutes, capped by the
original browser login expiry. The server sends the DB-clock remaining
seconds in the exact approval frame; the native panel does not renew or
persist a credential. Replay checks do not extend the active deadline, even
if the browser login is later extended. Each read still checks the exact
login, team access epoch, session/execution/fence, stored proof and deadline
before and after the signed result. The active context and maximum of 120
pages bound the socket; no mutation or second application frame is accepted.

Actual managed PostgreSQL tests check pending versus claimed expiry,
one-use contention, shorter original login expiry, no implicit extension,
and denial after DB-clock expiry. A real TLS socket with an accelerated
*test-only* poll receives nine heartbeats after the first reply (past the
original eight-page SSE limit), then revocation while the next response is
held still denies output. The same per-process owner stream capacity remains
conservative; longer sessions do not yet qualify multi-replica ingress or
seamless reconnect. If the socket is lost, the user must explicitly pair
again. A short-lived cryptographic reconnect grant would require its own
review; neither raw runner credentials nor browser cookies are transferred.

## Combined native and browser qualification

The optional actual native product fixture runs with `DELEGROVE_TEST_DESKTOP`,
`DELEGROVE_TEST_DESKTOP_ICD`, the pinned Chromium fixture and disposable
managed PostgreSQL. The actual unmodified Desktop panel connects to the
real gateway on the same HTTPS localhost origin used by Chromium. A
test-only bounded first-frame tap relays the synthetic comparison challenge
in memory to the Chromium driver; it never changes the frame, prints the
code, or becomes an application endpoint. Another fixture OIDC account
cannot preview the challenge. The owner explicitly reviews and approves
the exact session/execution, then the native panel visibly renders signed
owner-projected output. The original socket's row disappears on native
exit, and its owner slot becomes available. The fixture uses the normal
eight-second private replay cadence; its accelerated separate race case
would intentionally exhaust the 120-page bound before the native snapshot.
The headless test does not launch an external OS browser; it opens the
same fragment using disposable Chromium and the genuine fixture login.

The installed **synthetic** Helm qualification below separates native
host testing from the installed wire-protocol test. The ordinary optional
chart ingress terminates public TLS and forwards HTTP to port 8080. That
is intentionally not accepted by the native gateway today. Do not trust
a client-supplied forwarded-proto header or a namespace policy alone.
The qualified direct TLS listener has an independent disposable
certificate, explicit opt-in, exact host, shared SSE/native owner gate,
signal-driven shutdown and bounded header/upgrade rate. A representative
ingress could use TLS passthrough or
re-encrypt to an explicitly authenticated API hop (certificate and peer
identity checked by the API); choose and test a specific ingress rather
than claiming arbitrary proxy settings are secure. Prove the public TLS
origin, WebSocket upgrade, origin/header rejection, source upgrade-rate
limits, account/scope revocation and graceful drain without exposing
a runner or enabling real provider dispatch. Normal production routes
stay disabled pending a representative ingress, the organization's
security review, and a reviewed reconnect design.
The ordinary Linux package and shared owner capacity now have separate
synthetic qualification evidence below.

## Disposable direct TLS assembly

A restricted server startup mode now requires explicit
`DESKTOP_QUALIFICATION_CONFIRM_DISPOSABLE=1` with managed shared PostgreSQL,
OIDC, the existing explicit private owner-management client, demo-only
public admission, reserved `*.test` or `localhost` origin and independent
protected TLS certificate/key files. It cannot be combined with a local
runner, a probe/real workspace assignment or implicit TLS forwarding.
The Helm fixture value is disabled by default; enabling it requires a
reserved installed API namespace, owner management, no worker or ingress,
and an independent fixture TLS Secret. Startup checks exact certificate
hostname, validity, server-auth usage and separation from management keys
and roots. The process owns the direct TLS listener and does not infer
transport from forwarding headers.

The assembled browser and native handlers share one process owner-stream
gate. Pending and idle hijacked sockets are explicitly tracked and drained
on lifecycle cancellation before closing the private control client. The
actual compiled server process test used disposable managed PostgreSQL
and synthetic TLS discovery: ordinary preview kept `/desktop` absent,
the qualified listener rejected wrong Host, unapproved browser requests,
cookie/Authorization/Origin upgrade headers and plaintext forwarding,
and SIGINT closed both a pending challenge socket and an idle socket while
retiring the exact private row. No real task or credential appeared.
The installed Kubernetes interactive fixture is extended to use this
same direct TLS assembly through loopback port-forward with a separate
fixture CA, exact origin and signed owner replay. The actual hosted
[#169 interactive job](https://github.com/NLstn/delegrove/actions/runs/53110485220/job/164463079653)
passed this direct-TLS flow, including foreign-owner denial and source
revocation, and the two-replica extension below. It does not use a public
ingress.

## Shared capacity in the disposable multi-API qualification

Managed revision 35 adds an API-only `owner_stream_leases` table: one
owner UUID, random holder UUID, DB-clock expiry. It is not authentication,
a transcript, or a workload cleanup record. The process-local limit of two
streams remains. The explicit direct-TLS assembly additionally reserves one
owner slot across browser SSE and native WSS replicas, capped at 64 live
owners for the pilot. Ordinary production native routes remain disabled.
The API role needs SELECT/INSERT/UPDATE/DELETE on the new table, not DDL,
and the other trusted services must not have any grant on it.

Only short admission operations take a schema-scoped advisory transaction
lock. A slot expires after 45 seconds unless the exact live holder renews
it; renewal before and after each bounded private replay cannot revive an
expired or replaced holder. Local monotonic deadlines with a one-second
margin also bound private reads and writes. No stream holds a database lock while polling or
writing. A failed DB call closes the stream, and exact-holder release cannot
remove a replacement. Restore quarantine retires ephemeral slots, not
runtime reservations. Current owner/login/source authorization still runs
independently; capacity is not proof of authorization or strict distributed
mutual exclusion under arbitrary clock jumps or transport failure.

The disposable test uses two independent restricted PostgreSQL API pools,
separate process-local gates, real native TLS and the browser SSE route.
It checks cross-replica contention, exact-holder expiry and replacement,
reclamation and shared capacity without any real account or data.
The [#169 installed interactive job](https://github.com/NLstn/delegrove/actions/runs/53110485220/job/164463079653)
then passed with two independent chart-installed direct-TLS API
processes, exact separate pod port-forwards, cross-replica browser
approval, signed owner replay, both SSE/WSS contention directions,
positive source revocation and reacquisition. The installed client is
a Go implementation of the real native wire protocol. It does not prove
a native Desktop executable connected to the Kubernetes installation or
a real ingress/load balancer.

## Ordinary Linux plugin discovery and restart

The pinned OpenCode Desktop 2.7.0 host in
[#167](https://github.com/NLstn/delegrove/pull/167) passed normal
package discovery in its disposable Linux profile, without the
developer-only plugin directory override. The
[hosted main qualification](https://github.com/NLstn/delegrove/actions/runs/53094936624/job/164414681855)
exercised the host's network consent: declining leaves the plugin inactive,
explicit Enable permits exact TLS pairing, and a changed package requires
fresh consent. The rooted headless write harness used the real bundled
CLI, a disposable local session, and a fresh process restart. It retained
only the approved server origin and content-bound plugin trust; no prior
session, challenge, reply or automatic reconnect persisted. This is not
a real-window macOS or Windows restart, nor a system browser launch.
An ordinary plugin release/registry installation and production endpoint
are not claimed.

Remaining gates: representative TLS-preserving ingress (including upgrade
capacity limits, origin rejection and drain), actual native-to-installed
environment qualification, a reviewed reconnect flow and organization
security sign-off. The browser remains the control interface for submit,
follow-up, permission decisions and lifecycle commands.

### Candidate private gateway

For the next disposable ingress qualification, prefer the Kubernetes
[Gateway API TLSRoute](https://gateway-api.sigs.k8s.io/reference/api-types/tlsroute/)
with an explicit TLS Passthrough listener, a fixed exact hostname and
Service destination. TLSRoute is GA in Gateway API v1.5.0. One candidate
implementation is [Envoy Gateway TLS passthrough](https://gateway.envoyproxy.io/v1.10/tasks/security/tls-passthrough/).
Use a pinned controller and proxy in an isolated test cluster, not a
public load balancer or an arbitrary dynamic-forward-proxy route.
The API keeps the TLS private key; the gateway does not get its value.

The passthrough gateway sees a TCP/TLS connection, not the encrypted
HTTP Upgrade operation. Its
[listener connection cap](https://gateway.envoyproxy.io/v1.10/tasks/traffic/connection-limit/)
is not a per-user or per-source HTTP upgrade rate limit. The current API
has an additional process-wide pre-upgrade cap/rate and the shared
authenticated-owner capacity described above. A real external boundary
must also constrain source connections at a trusted network edge that
actually sees source addresses (for example the organization's private
access gateway/firewall); do not infer client identity from forwarding
headers, or add unauthenticated PROXY protocol parsing. Account and
source authorization must still be checked in Delegrove.

Before enabling a route, qualify correct SNI and backend certificate,
unknown SNI and wrong certificate rejection, no plaintext/forwarded-header
bypass, reverse path and bounded connections, explicit network-policy
allowance only from the selected gateway, cross-replica owner admission,
source revocation, and loss/drain/reacquisition. A gateway exposing a
TLSRoute or reporting Accepted/Programmed does not itself constitute
that proof. Keep the existing direct-TLS disposable mode and production
disabled until those checks and operator sign-off. This choice is a
candidate for testing, not a supported ingress configuration.

### Restricted data-plane qualification before a Gateway API controller

The default Envoy Gateway v1.10.1 installation includes a controller
ClusterRole that can read Secrets across namespaces; see the upstream
[threat model](https://gateway.envoyproxy.io/v1.10/tasks/security/threat-model/). A namespace watch
selector is not itself a credential boundary. For the first private
ingress qualification, use the actual pinned Envoy 1.40.2 data plane
as a static, tokenless pod in a separate restricted disposable namespace,
not that controller. Its generated immutable configuration contains only
the reserved fixture SNI, a numeric private API Service address and a
bounded connection policy. No TLS private key, provider credentials,
Kubernetes token or admin/debug listener enters the proxy. The controlled
API ingress policy selects only the named fixture gateway pod labels in
that exact namespace; the gateway's egress is limited to the exact API
pods/port. A second tokenless synthetic proxy with the same backend but
different pod labels must fail to reach it.

The locally exercised pinned executable passes the actual TLS inspector,
TCP proxy, exact backend certificate, unknown/no SNI and plaintext
rejection, aggregate connection cap and positive reacquisition tests.
The hosted interactive test additionally must prove these guardrails
against the installed API and authorized signed owner WSS/SSE replay,
revocation and positive cleanup. It is not a Gateway API controller,
production ingress, source-rate limiter, public LoadBalancer or actual
native Desktop-to-cluster end-to-end claim. If a Gateway API controller
is desired later, qualify its RBAC and namespace/Secret access
independently rather than accepting its default broader authority.
