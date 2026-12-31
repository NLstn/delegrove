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
capability-free launcher does not yet invoke the WSS gateway. Before
mounting, qualify the actual native panel and trusted TLS
reverse-proxy hop (no arbitrary forwarded-header assertion), ingress
per-source upgrade rate/HTTP header limits, and bounded reconnect UX. The
first read-only experiment requires fresh approval after reconnect.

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
