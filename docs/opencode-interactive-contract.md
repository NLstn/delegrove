# OpenCode 2.2.0 interactive transport contract

This is a runtime compatibility investigation for [#29](https://github.com/NLstn/delegrove/issues/29), not a public interactive endpoint or permission to enable shared dispatch. The existing one-shot workspace adapter remains unchanged. The production security and pilot gates remain in force.

## Observed pinned API

The checksum-verified Linux CLI reports `opencode v2.2.0`. It serves JSON OpenAPI 3.1 at `/openapi.json`; legacy paths such as `/event`, `/session` and `/global/health` return the web application HTML, not the older JSON/SSE endpoints. Do not copy examples for older OpenCode clients unchanged.

The actual loopback server and a disposable synthetic OpenAI-compatible provider establish the following contract:

| Operation | Pinned endpoint and behavior |
| --- | --- |
| Create | `POST /api/session` returns `data.id` and accepts the fixed approved model reference. |
| Admit input | `POST /api/session/{sessionID}/prompt` returns a durable inbox item with `data.id`, `sessionID`, payload and delivery. A supplied `msg_...` ID repeated with a different body returned the original admission rather than a conflict, although the response timestamp could change. |
| Listen | `GET /api/event` is SSE. Each observed event has an ID in its JSON payload, not necessarily an SSE `id:` field. The initial event is `server.connected`. |
| Tool permission | `permission.asked` identifies the session, request, tool action, resources and tool-call source. `GET /api/session/{sessionID}/permission` lists pending requests. `POST /api/session/{sessionID}/permission/{requestID}/reply` accepts `once`, `always` or `reject`, returning 204 for a successful reply; wrong-session and consumed requests returned 404. |
| Interrupt | `POST /api/session/{sessionID}/interrupt` returns `interrupted: true` for an active turn. A pending read was aborted, its permission vanished, and a later reply was denied. An idle interrupt returned false. |
| Read state | `GET /api/session/{sessionID}/message` provides session messages. `GET /api/experimental/session/{sessionID}/log?after=N&follow=false` is described as a log in the actual schema. In the local run after two turns, however, it returned only a `log.synced` cursor even for `after=0`; it is not a proven replay source. |

The incoming live stream includes both durable events (with aggregate ID, sequence and version) and non-durable events, e.g. text deltas, usage notifications and permission requests. The observed permission requests include a wildcard save suggestion; the platform must not convert that into persisted wildcard permission. Raw tool input and locations contain filesystem paths. These observations are from synthetic tasks, not authorization evidence for different Delegrove users.

## Consequences for Delegrove

- Keep the 2.2 server bound to the workload's loopback interface and protected with an independent, ephemeral local credential. The browser never connects directly to this server. Runtime-local Basic authentication is not tenant or task authorization.
- Use only the specific prompt, read-state, stream, interrupt and single-decision operations required by the versioned client. No generic relay of OpenCode API paths, user-selected models, tools, attachments or configuration.
- The outbound workload-bound bridge must check the current session, execution lease, workload identity, current user/team membership and policy at each event and decision. The owner-facing API independently checks those before reading or replaying, including while a stream is open.
- Maintain Delegrove's own monotonically increasing, persisted event cursor. Dedupe immutable source IDs within a single execution/fence. Neither the source sequence nor `Last-Event-ID` on the runtime event stream is sufficient for end-to-end replay. Reconcile from scoped message/state snapshots on runtime reconnect; explicitly indicate any irrecoverable gap rather than silently inventing or replaying deltas.
- Never store or relay the entire raw runtime event payload. Normalize bounded, versioned user-visible fields; suppress credentials, filesystem details, internal reasoning and raw tool parameters. Use the same owner/team and revocation boundary as encrypted workspace output for persisted private content.
- Bind every submitted text message to owner, session and execution fence, with an application-level idempotency key and payload digest. A conflicting retry must fail rather than reuse the source admission. Permission decisions are narrowly scoped, one-shot or reject, expiring and idempotent; stale approval cannot resume a replacement execution or widen broker/network/provider policy.
- Keep the noninteractive one-shot adapter as a fallback. Only enable interactive dispatch after its own actual isolated runtime, replay, revocation, cancellation and authorization qualification succeeds.

The first compatibility test uses a real pinned CLI with a local synthetic read, disconnect and reconnect while the read awaits approval, explicit one-shot approval and cancellation during a second pending read. It does not test the Delegrove SSE endpoint or establish a production-ready interactive path.

## Versioned private client (not yet connected to a worker)

The runner's private 2.2 client only accepts a numeric IPv4 loopback endpoint,
a per-process local credential and the resolved Delegrove model alias. It does
not follow redirects, use ambient proxies or expose arbitrary HTTP routes.
Session creation fixes the runtime's local title and checks its returned model
and session identity. In the actual fixture, omitting a title added two
streaming inference requests; supplying the fixed title avoided those calls.
Delegrove can keep the user-facing title in its own session record.

The client binds follow-ups, permission listing, one-shot decisions and
interrupts to the created runtime session; it rejects conflicting prompt
responses, invalid IDs and persistent permission decisions. Its bounded event
reader drops unrelated sessions, unknown events, reasoning, credentials, raw
tool parameters and volatile text deltas. Only final assistant text is accepted
as private runtime-local data, alongside narrowly selected lifecycle and
permission IDs. Malformed or oversized frames terminate the subscription;
reconnecting is a state-reconciliation operation, not a successful replay.

A bounded recent-message query (`GET /api/session/{id}/message?limit=32`)
was verified against the actual pinned server. The response has reverse
chronological user, assistant and idle entries plus opaque cursors. The client
projects stable IDs, completed assistant text blocks and known idle outcomes
only; tool output, tool input and user prompt text are not returned. This
snapshot does not establish a complete log or recover a missing delta cursor.

These runtime-local text and permission data fields **must** pass a separate,
policy-aware credential-redaction and encrypted owner-scoped persistence
boundary before exposure. Durable application idempotency, workload-authority
checks, reconnect reconciliation, access revocation and the Delegrove
SSE/UI are still to be implemented and qualified. The client is not yet a
session adapter; there are no new production endpoints or assignment paths.
