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
