package model

import (
	"encoding/hex"
	"github.com/google/uuid"
	"regexp"
)

// These private tables are not registered with OData. Lifecycle and user
// authorization precede access to them. Never grant them to workloads, the
// management API or the queue worker. Only the trusted control owns the
// journal; an independent read service may be designed later.
type LegacyInteractiveCursor struct {
	SessionID uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID   uuid.UUID `gorm:"type:uuid;not null"`
	TeamID    uuid.UUID `gorm:"type:uuid;not null"`
	// A legacy cursor with insufficient or mixed durable evidence keeps
	// a NULL execution and zero fence. It is unavailable to live/replay
	// operations and can never be silently rebound by a runtime.
	ExecutionID         *uuid.UUID `gorm:"type:uuid;index"`
	Fence               int64      `gorm:"not null;default:0;check:interactive_cursor_scope,(execution_id IS NULL AND fence = 0) OR (execution_id IS NOT NULL AND fence > 0)"`
	LastSequence        int64      `gorm:"not null;check:interactive_cursor_sequence,last_sequence >= replay_floor"`
	ReplayFloor         int64      `gorm:"not null;check:interactive_cursor_floor,replay_floor >= 0"`
	LastCommandSequence int64      `gorm:"not null;default:0;check:interactive_cursor_command,last_command_sequence >= 0"`
}

// LegacyInteractiveCursor preserves the revision-18 session cursor as an
// immutable migration witness. Runtime control may only read it to refuse
// a new history for an old or quarantined session.
func (LegacyInteractiveCursor) TableName() string { return "interactive_cursors" }

// InteractiveCursor is the exact execution segment cursor. Its immutable
// start offsets keep session-global event/command IDs monotonic, while
// retention can advance only the segment's own replay floor. Only the
// first segment can currently be created by normal journal entry points.
// A successor requires a separate qualified admission transaction.
type InteractiveCursor struct {
	ExecutionID            *uuid.UUID `gorm:"type:uuid;primaryKey;not null;check:interactive_segment_execution,execution_id IS NOT NULL AND fence > 0"`
	SessionID              uuid.UUID  `gorm:"type:uuid;not null;uniqueIndex:idx_interactive_segment_ordinal,priority:1"`
	OwnerID                uuid.UUID  `gorm:"type:uuid;not null"`
	TeamID                 uuid.UUID  `gorm:"type:uuid;not null"`
	Fence                  int64      `gorm:"not null"`
	Ordinal                int64      `gorm:"not null;default:1;uniqueIndex:idx_interactive_segment_ordinal,priority:2;check:interactive_segment_lineage,(ordinal = 1 AND predecessor_execution_id IS NULL AND checkpoint_id IS NULL AND origin_sequence = 0 AND origin_command_sequence = 0) OR (ordinal > 1 AND predecessor_execution_id IS NOT NULL AND checkpoint_id IS NOT NULL AND predecessor_execution_id <> execution_id)"`
	PredecessorExecutionID *uuid.UUID `gorm:"type:uuid;uniqueIndex"`
	CheckpointID           *uuid.UUID `gorm:"type:uuid;uniqueIndex"`
	OriginSequence         int64      `gorm:"not null;default:0;check:interactive_segment_event_range,origin_sequence >= 0 AND replay_floor >= origin_sequence AND last_sequence >= replay_floor"`
	OriginCommandSequence  int64      `gorm:"not null;default:0;check:interactive_segment_command_range,origin_command_sequence >= 0 AND last_command_sequence >= origin_command_sequence"`
	LastSequence           int64      `gorm:"not null"`
	ReplayFloor            int64      `gorm:"not null"`
	LastCommandSequence    int64      `gorm:"not null;default:0"`
}

func (InteractiveCursor) TableName() string { return "interactive_segment_cursors" }

type InteractiveEvent struct {
	SessionID     uuid.UUID `gorm:"type:uuid;primaryKey"`
	Sequence      int64     `gorm:"primaryKey;autoIncrement:false;check:interactive_event_sequence,sequence > 0"`
	ExecutionID   uuid.UUID `gorm:"type:uuid;not null;index:idx_interactive_source_scope,priority:1"`
	OwnerID       uuid.UUID `gorm:"type:uuid;not null;index:idx_interactive_owner"`
	TeamID        uuid.UUID `gorm:"type:uuid;not null"`
	Fence         int64     `gorm:"not null;index:idx_interactive_source_scope,priority:2;check:interactive_event_fence,fence > 0"`
	KeyID         string    `gorm:"size:64;not null;uniqueIndex:idx_interactive_source,priority:1"`
	SourceTag     string    `gorm:"size:64;not null;uniqueIndex:idx_interactive_source,priority:2;index:idx_interactive_source_scope,priority:3"`
	ContentTag    string    `gorm:"size:64;not null"`
	CreatedMillis int64     `gorm:"not null;check:interactive_event_created,created_millis > 0"`
	ExpiresMillis int64     `gorm:"not null;index;check:interactive_event_expiry,expires_millis > created_millis"`
	CipherBytes   int64     `gorm:"not null;check:interactive_event_size,cipher_bytes > 0 AND cipher_bytes <= 524288"`
	Ciphertext    []byte    `gorm:"not null"`
}

// InteractiveCommand holds an immutable, encrypted owner command. State
// transitions record intent and observed runtime admission, not execution
// outcome. The raw prompt and runtime response are never indexed.
type InteractiveCommand struct {
	SessionID          uuid.UUID `gorm:"type:uuid;primaryKey;uniqueIndex:idx_interactive_command_sequence,priority:1"`
	ID                 uuid.UUID `gorm:"type:uuid;primaryKey"`
	Sequence           int64     `gorm:"not null;uniqueIndex:idx_interactive_command_sequence,priority:2;check:interactive_command_sequence,sequence > 0"`
	ExecutionID        uuid.UUID `gorm:"type:uuid;not null;index:idx_interactive_command_scope,priority:1"`
	OwnerID            uuid.UUID `gorm:"type:uuid;not null;index:idx_interactive_command_owner"`
	TeamID             uuid.UUID `gorm:"type:uuid;not null"`
	Fence              int64     `gorm:"not null;index:idx_interactive_command_scope,priority:2;check:interactive_command_fence,fence > 0"`
	Kind               string    `gorm:"size:32;not null"`
	KeyID              string    `gorm:"size:64;not null"`
	PayloadTag         string    `gorm:"size:64;not null"`
	CreatedMillis      int64     `gorm:"not null;check:interactive_command_created,created_millis > 0"`
	ExpiresMillis      int64     `gorm:"not null;check:interactive_command_expiry,expires_millis > created_millis"`
	RetainUntilMillis  int64     `gorm:"not null;index;check:interactive_command_retention,retain_until_millis >= expires_millis"`
	CipherBytes        int64     `gorm:"not null;check:interactive_command_size,cipher_bytes > 0 AND cipher_bytes <= 524288"`
	Ciphertext         []byte    `gorm:"not null"`
	State              string    `gorm:"size:32;not null;check:interactive_command_state,(state = 'queued' AND claimed_millis = 0 AND acknowledged_millis = 0) OR (state = 'claimed' AND claimed_millis >= created_millis AND claimed_millis < expires_millis AND acknowledged_millis = 0) OR (state = 'acknowledged' AND claimed_millis >= created_millis AND claimed_millis < expires_millis AND acknowledged_millis >= claimed_millis)"`
	ClaimedMillis      int64     `gorm:"not null;default:0"`
	AcknowledgedMillis int64     `gorm:"not null;default:0"`
}

// InteractivePermission records a qualified native request with encrypted
// runtime identity and resource scope. Only the trusted control may bind
// one decision command; none of these records grants sandbox permissions.
type InteractivePermission struct {
	SessionID         uuid.UUID  `gorm:"type:uuid;primaryKey;uniqueIndex:idx_permission_command,priority:1"`
	ID                uuid.UUID  `gorm:"type:uuid;primaryKey"`
	ExecutionID       uuid.UUID  `gorm:"type:uuid;not null;index:idx_interactive_permission_scope,priority:1"`
	OwnerID           uuid.UUID  `gorm:"type:uuid;not null;index:idx_interactive_permission_owner"`
	TeamID            uuid.UUID  `gorm:"type:uuid;not null"`
	Fence             int64      `gorm:"not null;index:idx_interactive_permission_scope,priority:2;check:interactive_permission_fence,fence > 0"`
	KeyID             string     `gorm:"size:64;not null;uniqueIndex:idx_interactive_permission_source,priority:1"`
	SourceTag         string     `gorm:"size:64;not null;uniqueIndex:idx_interactive_permission_source,priority:2"`
	ContentTag        string     `gorm:"size:64;not null"`
	CreatedMillis     int64      `gorm:"not null;check:interactive_permission_created,created_millis > 0"`
	ExpiresMillis     int64      `gorm:"not null;check:interactive_permission_expiry,expires_millis > created_millis"`
	RetainUntilMillis int64      `gorm:"not null;index;check:interactive_permission_retention,retain_until_millis >= expires_millis"`
	CipherBytes       int64      `gorm:"not null;check:interactive_permission_size,cipher_bytes > 0 AND cipher_bytes <= 524288"`
	Ciphertext        []byte     `gorm:"not null"`
	DecisionID        *uuid.UUID `gorm:"type:uuid;uniqueIndex:idx_permission_command,priority:2"`
}

// InteractiveRuntimeGrant is distinct from inference tickets and stores
// immutable scoped provisioning evidence only, not plaintext credentials.
// One record per execution prevents automatic replacement after an
// ambiguous delivery. Current phase/lease/access and expiry gate all use.
type InteractiveRuntimeGrant struct {
	ExecutionID       uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID         uuid.UUID `gorm:"type:uuid;not null;index"`
	OwnerID           uuid.UUID `gorm:"type:uuid;not null"`
	TeamID            uuid.UUID `gorm:"type:uuid;not null"`
	HolderID          uuid.UUID `gorm:"type:uuid;not null"`
	PodID             uuid.UUID `gorm:"type:uuid;not null"`
	Fence             int64     `gorm:"not null;check:interactive_runtime_fence,fence > 0"`
	Installation      string    `gorm:"size:71;not null"`
	InputDigest       string    `gorm:"size:64;not null"`
	PhasePlanDigest   string    `gorm:"size:64;not null"`
	CertificateDigest string    `gorm:"size:64;not null"`
	AccessEpoch       uint64    `gorm:"not null;check:interactive_runtime_epoch,access_epoch >= 0"`
	Mode              string    `gorm:"size:32;not null;check:interactive_runtime_mode,mode = 'interactive-v1'"`
	Generation        uuid.UUID `gorm:"type:uuid;not null;uniqueIndex"`
	KeyID             string    `gorm:"size:64;not null"`
	IssuedMillis      int64     `gorm:"not null;check:interactive_runtime_issued,issued_millis > 0"`
	ExpiresMillis     int64     `gorm:"not null;index;check:interactive_runtime_expiry,expires_millis > issued_millis"`
	// Legacy pre-inference private grants have no model binding and
	// are not inference-capable. Never backfill from a current connection.
	ModelConnectionID       *uuid.UUID `gorm:"type:uuid"`
	ModelConnectionRevision int64      `gorm:"not null;default:0"`
	ModelGenerationID       *uuid.UUID `gorm:"type:uuid"`
	ModelPolicyDigest       string     `gorm:"size:64;not null;default:''"`
	ModelAlias              string     `gorm:"size:63;not null;default:''"`
}

// InteractiveModelPin is immutable within the exact runtime generation.
// No key is persisted. Replacing/rotating the provider connection never
// silently changes an already issued interactive model grant.
type InteractiveModelPin struct {
	ConnectionID, GenerationID uuid.UUID
	ConnectionRevision         int64
	PolicyDigest, Alias        string
}

var interactiveModelAlias = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func (p InteractiveModelPin) Valid() bool {
	decoded, e := hex.DecodeString(p.PolicyDigest)
	return p.ConnectionID != uuid.Nil && p.GenerationID != uuid.Nil && p.ConnectionRevision > 0 && e == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == p.PolicyDigest && interactiveModelAlias.MatchString(p.Alias)
}
func (g InteractiveRuntimeGrant) ModelPin() InteractiveModelPin {
	if g.ModelConnectionID == nil || g.ModelGenerationID == nil {
		return InteractiveModelPin{}
	}
	return InteractiveModelPin{*g.ModelConnectionID, *g.ModelGenerationID, g.ModelConnectionRevision, g.ModelPolicyDigest, g.ModelAlias}
}
func (g *InteractiveRuntimeGrant) BindModel(p InteractiveModelPin) {
	c, id := p.ConnectionID, p.GenerationID
	g.ModelConnectionID = &c
	g.ModelGenerationID = &id
	g.ModelConnectionRevision = p.ConnectionRevision
	g.ModelPolicyDigest = p.PolicyDigest
	g.ModelAlias = p.Alias
}

// InteractiveNativeSession is the private one-creation intent and encrypted
// native session/settled history checkpoint for one exact runtime grant.
// Raw native identifiers and anchors are not indexed or exposed to owners.
type InteractiveNativeSession struct {
	ExecutionID       uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID         uuid.UUID `gorm:"type:uuid;not null;index"`
	OwnerID           uuid.UUID `gorm:"type:uuid;not null"`
	TeamID            uuid.UUID `gorm:"type:uuid;not null"`
	Fence             int64     `gorm:"not null;check:interactive_native_fence,fence > 0"`
	GrantGeneration   uuid.UUID `gorm:"type:uuid;not null;uniqueIndex"`
	CreationID        uuid.UUID `gorm:"type:uuid;not null;uniqueIndex"`
	State             string    `gorm:"size:16;not null;check:interactive_native_state,state IN ('creating','bound')"`
	Revision          int64     `gorm:"not null;check:interactive_native_revision,revision >= 0"`
	LastEventSequence int64     `gorm:"not null;check:interactive_native_sequence,last_event_sequence >= 0"`
	KeyID             string    `gorm:"size:64;not null;default:''"`
	PayloadTag        string    `gorm:"size:64;not null;default:''"`
	AdvanceTag        string    `gorm:"size:64;not null;default:''"`
	CipherBytes       int64     `gorm:"not null;check:interactive_native_size,cipher_bytes >= 0 AND cipher_bytes <= 2048"`
	Ciphertext        []byte
	CreatedMillis     int64 `gorm:"not null;check:interactive_native_created,created_millis > 0"`
	RetainUntilMillis int64 `gorm:"not null;index;check:interactive_native_retention,retain_until_millis > created_millis"`
}

// InteractiveFinish is private trusted readiness, explicit owner request
// and positive settled completion evidence for one exact runtime. It
// contains no raw native ID/anchor, prompt, source content or provider key.
// Scope and retention are immutable; ready evidence can be refreshed only
// before an explicit request; requested/accepted evidence cannot requeue.
type InteractiveFinish struct {
	ExecutionID       uuid.UUID  `gorm:"type:uuid;primaryKey"`
	SessionID         uuid.UUID  `gorm:"type:uuid;not null;index"`
	OwnerID           uuid.UUID  `gorm:"type:uuid;not null"`
	TeamID            uuid.UUID  `gorm:"type:uuid;not null"`
	Fence             int64      `gorm:"not null;check:interactive_finish_fence,fence > 0"`
	GrantGeneration   uuid.UUID  `gorm:"type:uuid;not null"`
	ReadyID           uuid.UUID  `gorm:"type:uuid;not null"`
	RequestID         *uuid.UUID `gorm:"type:uuid"`
	State             string     `gorm:"size:16;not null;check:interactive_finish_state,state IN ('ready','requested','accepted')"`
	NativeRevision    int64      `gorm:"not null;check:interactive_finish_revision,native_revision >= 3"`
	EventSequence     int64      `gorm:"not null;check:interactive_finish_event,event_sequence >= 0"`
	CommandSequence   int64      `gorm:"not null;check:interactive_finish_command,command_sequence > 0"`
	CheckpointTag     string     `gorm:"size:64;not null"`
	ReadyMillis       int64      `gorm:"not null"`
	ExpiresMillis     int64      `gorm:"not null"`
	RequestedMillis   int64      `gorm:"not null;default:0"`
	AcceptedMillis    int64      `gorm:"not null;default:0"`
	AcceptDigest      string     `gorm:"size:64;not null;default:''"`
	RetainUntilMillis int64      `gorm:"not null;index"`
}

// InteractiveFinishProof is a nonsecret, immutable control-to-worker
// receipt. The coordinator may SELECT it but can neither INSERT nor
// UPDATE. Keeping it separate prevents the worker's legitimate
// workspace-plan INSERT from manufacturing positive finish evidence.
type InteractiveFinishProof struct {
	ExecutionID     uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID       uuid.UUID `gorm:"type:uuid;not null;index"`
	OwnerID         uuid.UUID `gorm:"type:uuid;not null"`
	TeamID          uuid.UUID `gorm:"type:uuid;not null"`
	Fence           int64     `gorm:"not null;check:interactive_finish_proof_fence,fence > 0"`
	GrantGeneration uuid.UUID `gorm:"type:uuid;not null"`
	Installation    string    `gorm:"size:71;not null"`
	Digest          string    `gorm:"size:64;not null"`
	AcceptedMillis  int64     `gorm:"not null;check:interactive_finish_proof_accepted,accepted_millis > 0"`
}

// InteractiveNativeCheckpoint retains only an authenticated encrypted
// candidate. It is not a suspension, reclaim receipt, or resume authority.
// There is at most one candidate per execution and grant generation; no
// native IDs, prompts, paths or unkeyed content digests are indexed. No
// browser, worker or agent role is granted this table. Trusted control
// may only insert/read a candidate.
type InteractiveNativeCheckpoint struct {
	ExecutionID     uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID       uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID         uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID          uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence           int64     `gorm:"not null;check:interactive_checkpoint_fence,fence > 0" json:"-"`
	GrantGeneration uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID    uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	KeyID           string    `gorm:"size:64;not null;check:interactive_checkpoint_key,length(key_id) > 0" json:"-"`
	ContentTag      string    `gorm:"size:64;not null;check:interactive_checkpoint_tag,length(content_tag) = 64" json:"-"`
	CreatedMillis   int64     `gorm:"not null;check:interactive_checkpoint_created,created_millis > 0" json:"-"`
	ExpiresMillis   int64     `gorm:"not null;index;check:interactive_checkpoint_expiry,expires_millis > created_millis AND expires_millis - created_millis <= 604800000" json:"-"`
	CipherBytes     int64     `gorm:"not null;check:interactive_checkpoint_size,cipher_bytes > 0 AND cipher_bytes <= 524352 AND cipher_bytes = length(ciphertext)" json:"-"`
	Ciphertext      []byte    `gorm:"not null" json:"-"`
}

func (InteractiveNativeCheckpoint) String() string   { return "[private encrypted native checkpoint]" }
func (InteractiveNativeCheckpoint) GoString() string { return "[private encrypted native checkpoint]" }

// InteractiveSuspendIntent is an immutable quiet-checkpoint reservation,
// not a stopped/reclaimed receipt or resume authorization. Its presence
// freezes new activity on the exact execution even after the capture
// deadline. Only the trusted control may create or read it; the agent,
// workers and browser-facing API cannot access it. No raw native ID,
// anchor, prompt, path, or credential is persisted.
type InteractiveSuspendIntent struct {
	ExecutionID        uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID          uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID            uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID             uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence              int64     `gorm:"not null;check:interactive_suspend_fence,fence > 0" json:"-"`
	GrantGeneration    uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	ReadyID            uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	RequestID          uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID       uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	NativeRevision     int64     `gorm:"not null;check:interactive_suspend_native,native_revision >= 3" json:"-"`
	EventSequence      int64     `gorm:"not null;check:interactive_suspend_events,event_sequence >= 0" json:"-"`
	CommandSequence    int64     `gorm:"not null;check:interactive_suspend_commands,command_sequence > 0" json:"-"`
	KeyID              string    `gorm:"size:64;not null" json:"-"`
	CheckpointTag      string    `gorm:"size:64;not null" json:"-"`
	IntentTag          string    `gorm:"size:64;not null" json:"-"`
	ReadyMillis        int64     `gorm:"not null" json:"-"`
	ReadyExpiresMillis int64     `gorm:"not null" json:"-"`
	ReservedMillis     int64     `gorm:"not null;check:interactive_suspend_reserved,reserved_millis >= ready_millis AND reserved_millis < ready_expires_millis" json:"-"`
	CaptureByMillis    int64     `gorm:"not null;check:interactive_suspend_capture,capture_by_millis > reserved_millis AND capture_by_millis - reserved_millis <= 60000" json:"-"`
	RetainUntilMillis  int64     `gorm:"not null;check:interactive_suspend_retention,retain_until_millis >= capture_by_millis AND retain_until_millis - reserved_millis <= 604800000" json:"-"`
}

func (InteractiveSuspendIntent) String() string   { return "[private suspend intent]" }
func (InteractiveSuspendIntent) GoString() string { return "[private suspend intent]" }

// InteractiveWorkspaceCheckpoint is an inactive encrypted full-tree
// candidate, independent from public reviewable artifacts. Only trusted
// control may read or insert it. It cannot prove stopped/reclaimed
// evidence, release quota or authorize restoration by itself.
type InteractiveWorkspaceCheckpoint struct {
	ExecutionID     uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID       uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID         uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID          uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence           int64     `gorm:"not null;check:interactive_tree_fence,fence > 0" json:"-"`
	GrantGeneration uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID    uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	KeyID           string    `gorm:"size:64;not null;check:interactive_tree_key,length(key_id)>0" json:"-"`
	CreatedMillis   int64     `gorm:"not null;check:interactive_tree_created,created_millis>0" json:"-"`
	ExpiresMillis   int64     `gorm:"not null;index;check:interactive_tree_expiry,expires_millis>created_millis AND expires_millis-created_millis<=604800000" json:"-"`
	CipherBytes     int64     `gorm:"not null;check:interactive_tree_size,cipher_bytes>0 AND cipher_bytes<=33554496 AND cipher_bytes=length(ciphertext)" json:"-"`
	Ciphertext      []byte    `gorm:"not null" json:"-"`
	// The separate bounded encrypted transfer manifest permits fresh
	// settlement/restore to recover the result proof without trusting a
	// client or indexing plaintext tree hashes. Legacy rows remain
	// deliberately unqualified (empty manifest), never backfilled.
	ManifestBytes      int64  `gorm:"not null;default:0;check:interactive_tree_manifest_size,manifest_bytes>=0 AND manifest_bytes<=512 AND (manifest_bytes=0 OR manifest_bytes=length(manifest_ciphertext))" json:"-"`
	ManifestCiphertext []byte `json:"-"`
}

func (InteractiveWorkspaceCheckpoint) String() string {
	return "[private encrypted workspace checkpoint]"
}
func (InteractiveWorkspaceCheckpoint) GoString() string {
	return "[private encrypted workspace checkpoint]"
}

// InteractiveSuspendStopProof authorizes only a short window to request a
// clean native stop after an independently authenticated captured checkpoint.
// It never proves a process stopped, a volume was reclaimed, or a session
// can resume. Only trusted control may insert/read this immutable row.
type InteractiveSuspendStopProof struct {
	ExecutionID       uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID         uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID           uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID            uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence             int64     `gorm:"not null;check:interactive_stop_fence,fence>0" json:"-"`
	GrantGeneration   uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID      uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	RequestID         uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	Installation      string    `gorm:"size:71;not null" json:"-"`
	IntentTag         string    `gorm:"size:64;not null" json:"-"`
	NativeTag         string    `gorm:"size:64;not null" json:"-"`
	KeyID             string    `gorm:"size:64;not null" json:"-"`
	StopTag           string    `gorm:"size:64;not null" json:"-"`
	CapturedMillis    int64     `gorm:"not null;check:interactive_stop_captured,captured_millis>0" json:"-"`
	AuthorizedMillis  int64     `gorm:"not null;check:interactive_stop_auth,authorized_millis>=captured_millis" json:"-"`
	StopByMillis      int64     `gorm:"not null;check:interactive_stop_window,stop_by_millis>authorized_millis AND stop_by_millis-authorized_millis<=15000" json:"-"`
	RetainUntilMillis int64     `gorm:"not null;check:interactive_stop_retention,retain_until_millis>=stop_by_millis AND retain_until_millis-captured_millis<=604800000" json:"-"`
}

func (InteractiveSuspendStopProof) String() string   { return "[private suspend stop authorization]" }
func (InteractiveSuspendStopProof) GoString() string { return "[private suspend stop authorization]" }

// InteractiveWorkspaceCheckpointProof is an immutable non-plaintext
// receipt for a sealed full-tree candidate and exact collector transfer.
// It does not by itself prove actual provider termination/reclamation,
// successful suspension, or authorization to resume.
type InteractiveWorkspaceCheckpointProof struct {
	ExecutionID      uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID        uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID          uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID           uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence            int64     `gorm:"not null;check:interactive_tree_proof_fence,fence>0" json:"-"`
	GrantGeneration  uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID     uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	KeyID            string    `gorm:"size:64;not null" json:"-"`
	CollectorDigest  string    `gorm:"size:64;not null" json:"-"`
	TerminalDigest   string    `gorm:"size:64;not null" json:"-"`
	ReservationTag   string    `gorm:"size:64;not null" json:"-"`
	NativeContentTag string    `gorm:"size:64;not null" json:"-"`
	ReceiptTag       string    `gorm:"size:64;not null" json:"-"`
	CreatedMillis    int64     `gorm:"not null;check:interactive_tree_proof_created,created_millis>0" json:"-"`
	ExpiresMillis    int64     `gorm:"not null;check:interactive_tree_proof_expiry,expires_millis>created_millis AND expires_millis-created_millis<=604800000" json:"-"`
}

func (InteractiveWorkspaceCheckpointProof) String() string {
	return "[private sealed workspace checkpoint proof]"
}
func (InteractiveWorkspaceCheckpointProof) GoString() string {
	return "[private sealed workspace checkpoint proof]"
}

// InteractiveResumeIntent reserves exactly one possible successor to a
// qualified, reclaimed suspension. It does not create an execution,
// renew an old grant, reserve compute, or authorize a runner. The trusted
// control must independently requalify the retained evidence and current
// policy before any later admission. The row is immutable and private.
type InteractiveResumeIntent struct {
	PredecessorExecutionID uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SuccessorExecutionID   uuid.UUID `gorm:"type:uuid;not null;uniqueIndex;check:interactive_resume_successor,successor_execution_id <> predecessor_execution_id" json:"-"`
	SessionID              uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID                uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID                 uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	PredecessorFence       int64     `gorm:"not null;check:interactive_resume_fence,predecessor_fence > 0" json:"-"`
	GrantGeneration        uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID           uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	RequestID              uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	SegmentOrdinal         int64     `gorm:"not null;check:interactive_resume_ordinal,segment_ordinal > 0" json:"-"`
	EventSequence          int64     `gorm:"not null;check:interactive_resume_event,event_sequence >= 0" json:"-"`
	CommandSequence        int64     `gorm:"not null;check:interactive_resume_command,command_sequence > 0" json:"-"`
	AccessEpoch            uint64    `gorm:"not null" json:"-"`
	Installation           string    `gorm:"size:71;not null" json:"-"`
	ReceiptTag             string    `gorm:"size:64;not null" json:"-"`
	ReservationTag         string    `gorm:"size:64;not null" json:"-"`
	NativeContentTag       string    `gorm:"size:64;not null" json:"-"`
	KeyID                  string    `gorm:"size:64;not null" json:"-"`
	IntentTag              string    `gorm:"size:64;not null" json:"-"`
	CreatedMillis          int64     `gorm:"not null;check:interactive_resume_created,created_millis > 0" json:"-"`
	ExpiresMillis          int64     `gorm:"not null;check:interactive_resume_expiry,expires_millis > created_millis AND expires_millis-created_millis <= 604800000" json:"-"`
}

func (InteractiveResumeIntent) String() string   { return "[private resume intent]" }
func (InteractiveResumeIntent) GoString() string { return "[private resume intent]" }
