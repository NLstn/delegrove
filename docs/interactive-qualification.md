# Interactive session and resume qualification

This maps the original roadmap acceptance criteria to the implemented
protocol and regression witnesses. These tests use disposable synthetic
users, credentials, repositories and model responses. Installed fixtures
exercise the real pinned OpenCode CLI, API, Kubernetes and isolated
worker. They are not a production deployment or a claim that arbitrary
OpenCode events and tokens are supported in the public API.

## Interactive sessions (#29)

| Requirement | Evidence |
| --- | --- |
| Sequenced persisted events and replay | `TestBrokerInteractiveJournal`, `TestBrokerInteractiveJournalRetention`, `TestPrivateOpenCodeEventProjection`; only approved bounded completed-text/status/permission projections reach the owner, not raw runtime events. |
| Owner-authorized SSE, duplicate/reconnect and disconnect | `TestInteractiveOwnerBrowserProxy` covers anonymous/foreign denial, same-stream concurrency, cancellation/disconnect, Last-Event-ID replay, gaps, held-response membership revocation, and scope recheck. `TestWorkspaceLiveInstalledInteractive` covers actual OIDC browser replay, repository-right revocation on an open stream, logout, and reconnect with the next exact sequence. |
| Explicit bounded follow-up and read-permission decisions | `TestBrokerInteractiveCommandAdmissionAndObservation`, `TestBrokerInteractiveCommandExpiryAndRetention`, `TestBrokerInteractivePermissionDecision`, `TestPrivateInteractiveCanonicalProtocol`, and the actual installed read/approve/edit/follow-up/finish flow. |
| Cancellation during a tool call and expired approval | `TestPrivateInteractiveNativeToolCancellation` starts the pinned local native server, waits for a real tool-permission request, calls the owner-bound cancellation action, verifies late approval/follow-up denied, and verifies the native process stopped without writing. `TestBrokerInteractivePermissionDecision` rejects expired approval. |
| One-shot fallback | The separate one-shot workspace agent mode remains pinned and is exercised by `TestWorkspaceLiveInstalledPilot` and `TestWorkspaceLiveMultiWorkerPilot`; raw native server access remains private. |

## Suspended sessions (#30)

| Requirement | Evidence |
| --- | --- |
| Encrypted bounded workspace and native history; no credential transfer | `TestNativeCheckpointCandidateStore`, `TestNativeCheckpointEnvelopeRejectsTamperScopeAndExpiry`, `TestNativeCheckpointRejectsRawEscapedEncodedAndSplitCredentialCanaries`, `TestWorkspaceCheckpointAuthenticatedFullTree`, `TestWorkspaceCheckpointRejectsWrongScopeProofAndSecrets`. |
| Capacity released only after teardown | `TestPrivateInteractiveSourceSuspendCapture` tests settlement gates with explicit synthetic stop receipts; `TestWorkspaceLiveInstalledInteractive` witnesses actual agent/collector stop, scoped grant retirement and PVC/PV reclamation, terminal allocation settlement, then another team's work while the original logical session remains suspended. |
| Fresh exact owner/model/source/quota/policy and new execution | `TestPrivateInteractiveOwnerLifecycle` exercises the signed owner route, rejects foreign and revoked source rights and disabled quota, and admits exactly one successor from concurrent requests; no lease or runtime grant is created by queue admission. `TestPrivateInteractiveResumeAdmission` exercises preparation/admission and immutable intent. `TestWorkspaceLiveInstalledInteractive` tests actual suspended replay, exact successor, restored native state, fresh permission, follow-up, and final patch. |
| Revoked model connection, expiry, interruption and abandonment | `TestPrivateInteractiveOwnerDisconnectSuspended` uses the real synthetic model connection disconnect and checks the signed resume route creates no execution, lease, grant, usage or intent. `TestNativeCheckpointCandidateStore` and `TestNativeCheckpointEnvelopeRejectsTamperScopeAndExpiry` exercise true expiry at the storage/cryptographic boundary (explicit future test time). `TestPrivateInteractiveSourceSuspendTransferInterrupted` rejects interrupted checkpoint delivery. `TestPrivateInteractiveOwnerAbandonSuspended` verifies cancellation retains the prior settlement and blocks resume. |

The supported owner API intentionally exposes sequenced completed
assistant text and bounded control state, not token-by-token native chat
or a raw OpenCode reverse proxy. The optional Desktop integration (#143)
must use this same authorization and replay boundary. Expiry is directly
tested at the storage boundary; the current installed test does not wait
for the entire configured retention period to elapse.
