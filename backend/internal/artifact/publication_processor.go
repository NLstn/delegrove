package artifact

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// PublicationProcessor belongs to a separately provisioned publisher service.
// It accepts only scoped durable approvals; it never exposes App signing or
// raw provider requests. No installed executable constructs it yet.
type PublicationProcessor struct {
	store    *PublicationStore
	provider *publicationGitHub
	signers  map[int64]*publicationAppSigner
}

func (*PublicationProcessor) String() string   { return "[private publication processor]" }
func (*PublicationProcessor) GoString() string { return "[private publication processor]" }

// Fixed official GitHub HTTPS transport only. Keys are supplied by trusted
// startup configuration and copied so the caller cannot mutate a live key.
func NewPublicationProcessor(store *PublicationStore, keys map[int64]*rsa.PrivateKey) (*PublicationProcessor, error) {
	if store == nil || store.role != model.PublicationPublisher {
		return nil, ErrArtifactUnavailable
	}
	provider := newPublicationGitHub(githubOrigin, nil)
	out, e := newPublicationProcessor(store, provider, keys)
	if e != nil {
		provider.Close()
		return nil, e
	}
	return out, nil
}
func newPublicationProcessor(store *PublicationStore, provider *publicationGitHub, keys map[int64]*rsa.PrivateKey) (*PublicationProcessor, error) {
	if store == nil || store.results == nil || store.role != model.PublicationPublisher || provider == nil || len(keys) == 0 || len(keys) > 16 {
		return nil, ErrArtifactUnavailable
	}
	out := &PublicationProcessor{store: store, provider: provider, signers: map[int64]*publicationAppSigner{}}
	fingerprints := map[[32]byte]bool{}
	for appID, key := range keys {
		if appID <= 0 || key == nil || key.N == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.Validate() != nil {
			return nil, ErrArtifactUnavailable
		}
		pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		fingerprint := sha256.Sum256(pub)
		if fingerprints[fingerprint] {
			return nil, ErrArtifactUnavailable
		}
		fingerprints[fingerprint] = true
		raw := x509.MarshalPKCS1PrivateKey(key)
		copy, e := x509.ParsePKCS1PrivateKey(raw)
		clear(raw)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		signer, e := newPublicationAppSigner(appID, copy)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		out.signers[appID] = signer
	}
	return out, nil
}
func (p *PublicationProcessor) Close() {
	if p != nil && p.provider != nil {
		p.provider.Close()
	}
}

// Load only a current login-bound approval. A prior claim for the exact
// same request is eligible for deterministic journal reconciliation, not a
// new claim. A distinct request for the same result cannot take over.
func (p *PublicationProcessor) load(ctx context.Context, scope model.Scope, execution, request uuid.UUID) (PublicationIntent, bool, error) {
	var empty PublicationIntent
	if p == nil || p.store == nil || p.store.role != model.PublicationPublisher || !scope.Valid() || scope.Local() || execution == uuid.Nil || request == uuid.Nil {
		return empty, false, ErrArtifactDenied
	}
	var intent PublicationIntent
	claimed := false
	e := p.store.results.tx(ctx, scope, func(tx *gorm.DB) error {
		row, e := readApproval(tx, scope, execution, request)
		if e != nil {
			return ErrArtifactDenied
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		intent, e = decodeApproval(row, now)
		if e != nil || intent.LoginID == "" || p.signers[intent.Write.AppID] == nil {
			return ErrArtifactDenied
		}
		if e = intent.checkDurableLoginLocked(tx); e != nil {
			return e
		}
		var op model.PublicationOperation
		e = scope.Rows(tx).Take(&op, "execution_id=?", execution).Error
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		if e != nil {
			return ErrArtifactUnavailable
		}
		if exact, e := readPublicationOperation(tx, scope, intent); e != nil || exact != op {
			return ErrPublicationClaimed
		}
		claimed = true
		return nil
	})
	if e != nil {
		return empty, false, e
	}
	return intent, claimed, nil
}

// process is reached only by the trusted private worker, never an owner
// HTTP call. It recovers exactly the persisted approval and plan, rechecking
// the original login and live credentials around every provider call.
func (p *PublicationProcessor) process(ctx context.Context, scope model.Scope, execution, request uuid.UUID) (PublicationStatus, error) {
	var empty PublicationStatus
	intent, claimed, e := p.load(ctx, scope, execution, request)
	if e != nil {
		return empty, e
	}
	ctx, e = intent.withDurableLogin(ctx)
	if e != nil {
		return empty, e
	}
	ctx, stop := context.WithDeadline(ctx, time.UnixMilli(intent.ExpiresMillis))
	defer stop()
	// A historical complete observation is already the requested outcome.
	// Do not re-mint an installation token merely to display it.
	if claimed {
		status, e := p.store.Status(ctx, scope, execution)
		if e != nil {
			return empty, e
		}
		if status.State == "draft_created" {
			return status, nil
		}
	} else {
		_, e = p.store.Claim(ctx, scope, execution, request)
		if e != nil && !errors.Is(e, ErrPublicationClaimed) {
			return empty, e
		}
	}
	claim, e := p.store.prepareClaimedPublication(ctx, scope, execution, request)
	if e != nil {
		return empty, e
	}
	if claim.intent != intent {
		return empty, ErrArtifactDenied
	}
	signer := p.signers[intent.Write.AppID]
	installation, e := p.store.issueClaimedInstallation(ctx, claim, p.provider, signer)
	if e != nil {
		return empty, e
	}
	plan, e := buildPublicationExecutionPlan(claim, installation)
	if e != nil {
		return empty, e
	}
	result, e := p.store.executeClaimedPublication(ctx, claim, plan, installation, p.provider)
	if e != nil {
		return empty, e
	}
	status, e := p.store.Status(ctx, scope, execution)
	if e != nil || status.State != "draft_created" || status.PullNumber != result.PullNumber || status.CommitSHA != result.CommitSHA || status.PullURL != result.URL {
		return empty, ErrArtifactDenied
	}
	return status, nil
}
