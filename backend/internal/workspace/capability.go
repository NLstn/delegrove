package workspace

import (
	"context"
	"encoding/json"
	"fmt"
	"gorm.io/gorm"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm/clause"
)

const maxCapabilityGrants = 128

type CapabilityObjectState struct {
	Identity          kube.WorkspaceCapabilityObjectReceipt
	CreateRequestedAt *time.Time
	ObservedAt        *time.Time
	DeleteRequestedAt *time.Time
	AbsentAt          *time.Time
}

type CapabilityState struct {
	Grant   model.WorkspaceCapabilityGrant
	Plan    kube.WorkspaceCapabilityPlan
	Objects []CapabilityObjectState
}

func canonicalCapability(v any) (string, error) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 8192 {
		return "", ErrUncertain
	}
	return string(raw), nil
}
func (l *locked) loadCapability(g model.WorkspaceCapabilityGrant) (CapabilityState, error) {
	var out CapabilityState
	if l.row == nil || g.ExecutionID != l.row.ExecutionID || g.Fence < l.row.LaunchFence || g.Fence > l.lease.Fence || g.Fence == l.lease.Fence && g.HolderID != l.lease.HolderID ||
		!hashValid(g.Digest, 32) || len(g.PlanJSON) > 8192 || len(g.ProgressJSON) > 8192 {
		return out, ErrUncertain
	}
	var p kube.WorkspaceCapabilityPlan
	var rows []CapabilityObjectState
	if json.Unmarshal([]byte(g.PlanJSON), &p) != nil || json.Unmarshal([]byte(g.ProgressJSON), &rows) != nil {
		return out, ErrUncertain
	}
	raw, e := canonicalCapability(p)
	if e != nil || raw != g.PlanJSON {
		return out, ErrUncertain
	}
	raw, e = canonicalCapability(rows)
	if e != nil || raw != g.ProgressJSON {
		return out, ErrUncertain
	}
	d, e := p.Digest()
	b, be := l.bound()
	if e != nil || be != nil || d != g.Digest || p.Workspace != l.plan || p.Bound != b || p.HolderID != g.HolderID || p.Fence != g.Fence || p.Actor != g.Actor || p.Mode != g.Mode || p.Generation != g.Generation {
		return out, ErrUncertain
	}
	expected, e := p.ExpectedCapabilityObjects()
	if e != nil || len(expected) != len(rows) {
		return out, ErrUncertain
	}
	seen := map[string]bool{}
	allObserved, allAbsent := true, true
	for i, s := range rows {
		id := s.Identity
		uid := string(id.UID)
		id.UID = ""
		if id != expected[i] || (s.ObservedAt == nil) != (uid == "") || uid != "" && (!exactID(uid) || seen[uid]) ||
			s.ObservedAt != nil && s.CreateRequestedAt == nil || s.DeleteRequestedAt != nil && (s.ObservedAt == nil || g.RevokeRequestedAt == nil) ||
			s.AbsentAt != nil && (g.RevokeRequestedAt == nil || s.CreateRequestedAt != nil && s.DeleteRequestedAt == nil) ||
			s.ObservedAt != nil && s.ObservedAt.Before(*s.CreateRequestedAt) ||
			s.DeleteRequestedAt != nil && (s.DeleteRequestedAt.Before(*s.ObservedAt) || s.DeleteRequestedAt.Before(*g.RevokeRequestedAt)) ||
			s.AbsentAt != nil && (s.AbsentAt.Before(*g.RevokeRequestedAt) || s.DeleteRequestedAt != nil && s.AbsentAt.Before(*s.DeleteRequestedAt)) {
			return out, ErrUncertain
		}
		if uid != "" {
			seen[uid] = true
		}
		if s.CreateRequestedAt != nil && i > 0 && (rows[i-1].ObservedAt == nil || s.CreateRequestedAt.Before(*rows[i-1].ObservedAt)) {
			return out, ErrUncertain
		}
		if s.DeleteRequestedAt != nil && i+1 < len(rows) && (rows[i+1].AbsentAt == nil || s.DeleteRequestedAt.Before(*rows[i+1].AbsentAt)) {
			return out, ErrUncertain
		}
		if g.TokenRequestedAt != nil && (s.ObservedAt == nil || g.TokenRequestedAt.Before(*s.ObservedAt)) {
			return out, ErrUncertain
		}
		if g.RevokedAt != nil && (s.AbsentAt == nil || g.RevokedAt.Before(*s.AbsentAt)) {
			return out, ErrUncertain
		}
		allObserved = allObserved && s.ObservedAt != nil
		allAbsent = allAbsent && s.AbsentAt != nil
	}
	if g.TokenRequestedAt != nil && !allObserved || (g.TokenIssuedAt == nil) != (g.TokenExpiresAt == nil) || g.TokenIssuedAt != nil &&
		(g.TokenRequestedAt == nil || g.TokenIssuedAt.Before(*g.TokenRequestedAt) || !g.TokenExpiresAt.After(*g.TokenIssuedAt) || g.TokenExpiresAt.After(g.TokenRequestedAt.Add(11*time.Minute))) ||
		g.RevokedAt != nil && (g.RevokeRequestedAt == nil || g.RevokedAt.Before(*g.RevokeRequestedAt) || !allAbsent || !hashValid(g.RevocationDigest, 32)) || g.RevokedAt == nil && g.RevocationDigest != "" {
		return out, ErrUncertain
	}
	return CapabilityState{Grant: g, Plan: p, Objects: rows}, nil
}

func (l *locked) capabilities() ([]CapabilityState, error) {
	var entries []model.WorkspaceCapabilityGrant
	if e := l.tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("execution_id = ?", l.execution.ID).Order("digest").Limit(maxCapabilityGrants + 1).Find(&entries).Error; e != nil {
		return nil, e
	}
	if len(entries) > maxCapabilityGrants {
		return nil, ErrUncertain
	}
	out := make([]CapabilityState, 0, len(entries))
	active := map[string]bool{}
	generations := map[string]map[int64]bool{}
	for _, g := range entries {
		s, e := l.loadCapability(g)
		if e != nil {
			return nil, e
		}
		key := fmt.Sprintf("%s/%d/%s", g.HolderID, g.Fence, g.Actor)
		if generations[key] == nil {
			generations[key] = map[int64]bool{}
		}
		if generations[key][g.Generation] {
			return nil, ErrUncertain
		}
		generations[key][g.Generation] = true
		if g.RevokedAt == nil {
			if active[g.Actor] {
				return nil, ErrUncertain
			}
			active[g.Actor] = true
		}
		out = append(out, s)
	}
	for _, gs := range generations {
		for n := int64(1); n <= int64(len(gs)); n++ {
			if !gs[n] {
				return nil, ErrUncertain
			}
		}
	}
	return out, nil
}
func (l *locked) capability(digest string) (CapabilityState, error) {
	if !hashValid(digest, 32) {
		return CapabilityState{}, ErrUncertain
	}
	all, e := l.capabilities()
	if e != nil {
		return CapabilityState{}, e
	}
	for _, s := range all {
		if s.Grant.Digest == digest {
			return s, nil
		}
	}
	return CapabilityState{}, ErrUncertain
}

func (l *locked) capabilityAuthorized(p kube.WorkspaceCapabilityPlan) error {
	if l.row == nil || p.HolderID != l.lease.HolderID || p.Fence != l.lease.Fence || p.Workspace != l.plan || !p.Valid() {
		return ErrStale
	}
	b, e := l.bound()
	if e != nil || p.Bound != b {
		return ErrUncertain
	}
	all, e := l.phases()
	if e != nil {
		return e
	}
	if p.Mode == kube.WorkspaceLaunchCapability {
		if !l.original() {
			return ErrStale
		}
		if e = l.authorize(); e != nil {
			return e
		}
		switch p.Actor {
		case kube.WorkspaceTransferActor:
			if (all[Stage] == nil || all[Stage].AbsentAt == nil) && l.readyFor(Stage, all) == nil || (all[Collector] == nil || all[Collector].AbsentAt == nil) && l.readyFor(Collector, all) == nil {
				return nil
			}
		case kube.WorkspaceAgentActor:
			if all[Agent] == nil || all[Agent].AbsentAt == nil {
				return l.readyFor(Agent, all)
			}
		}
		return ErrUncertain
	}
	if p.Actor == kube.WorkspaceReclaimActor {
		if l.row.ReclaimedAt != nil {
			return ErrStale
		}
		return l.readyForReclaim(all)
	}
	// A successor can clean only a real previously requested phase, never
	// acquire broad launch privileges or an unrelated capability.
	if l.row.AbortedAt == nil {
		// During a long normal execution the original launch token may
		// expire. Once the old grant is revoked, a read/cleanup-only
		// generation may observe exact previously-created resources.
		// No new Pod, Secret or activation authority follows from it.
		if !l.original() || l.authorize() != nil {
			return ErrStale
		}
	} else if l.lease.Phase != Cleaning {
		return ErrStale
	}
	for _, name := range []string{Stage, Agent, Collector} {
		row := all[name]
		if row == nil || row.CreateRequestedAt == nil || row.AbsentAt != nil {
			continue
		}
		if name == Agent && p.Actor == kube.WorkspaceAgentActor || name != Agent && p.Actor == kube.WorkspaceTransferActor {
			return nil
		}
	}
	return ErrUncertain
}

func (l *locked) updateCapability(s CapabilityState, values map[string]any) error {
	if values == nil {
		values = map[string]any{}
	}
	raw, e := canonicalCapability(s.Objects)
	if e != nil {
		return e
	}
	values["progress_json"] = raw
	res := l.tx.Model(&model.WorkspaceCapabilityGrant{}).Where("digest = ? AND execution_id = ?", s.Grant.Digest, l.execution.ID).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrUncertain
	}
	return nil
}

// PlanControllerCapability freezes non-secret role/account intent. A previous
// generation or holder's grant for this actor must be revoked before the
// next grant is authorized. The exact bound workspace comes from the journal.
func (j *Journal) PlanControllerCapability(ctx context.Context, r Ref, p kube.WorkspaceCapabilityPlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if e := l.capabilityAuthorized(p); e != nil {
			return e
		}
		d, e := p.Digest()
		if e != nil {
			return e
		}
		all, e := l.capabilities()
		if e != nil {
			return e
		}
		var last int64
		for _, s := range all {
			g := s.Grant
			if g.Digest == d {
				if g.RevokeRequestedAt != nil {
					return ErrStale
				}
				return nil
			}
			if g.Actor == p.Actor {
				if g.RevokedAt == nil {
					return ErrUncertain
				}
				if g.HolderID == p.HolderID && g.Fence == p.Fence && g.Generation > last {
					last = g.Generation
				}
			}
		}
		if len(all) >= maxCapabilityGrants || p.Generation != last+1 {
			return ErrUncertain
		}
		expected, e := p.ExpectedCapabilityObjects()
		if e != nil {
			return e
		}
		rows := make([]CapabilityObjectState, 0, len(expected))
		for _, id := range expected {
			rows = append(rows, CapabilityObjectState{Identity: id})
		}
		raw, e := canonicalCapability(p)
		if e != nil {
			return e
		}
		progress, e := canonicalCapability(rows)
		if e != nil {
			return e
		}
		return l.tx.Create(&model.WorkspaceCapabilityGrant{Digest: d, ExecutionID: r.ExecutionID, HolderID: r.HolderID, Fence: r.Fence, Generation: p.Generation, Actor: p.Actor, Mode: p.Mode, PlanJSON: raw, ProgressJSON: progress}).Error
	})
}
func (j *Journal) InspectControllerCapabilities(ctx context.Context, r Ref) ([]CapabilityState, error) {
	var out []CapabilityState
	e := j.transaction(ctx, r, true, func(l *locked) error {
		var e error
		out, e = l.capabilities()
		return e
	})
	return out, e
}
func (l *locked) capabilityFresh(s CapabilityState) error {
	if s.Grant.RevokeRequestedAt != nil || s.Grant.TokenRequestedAt != nil {
		return ErrStale
	}
	return l.capabilityAuthorized(s.Plan)
}

func (j *Journal) RequestCapabilityObjectCreate(ctx context.Context, r Ref, d string, index int) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if e = l.capabilityFresh(s); e != nil {
			return e
		}
		if index < 0 || index >= len(s.Objects) || s.Objects[index].CreateRequestedAt != nil || index > 0 && s.Objects[index-1].ObservedAt == nil {
			return ErrUncertain
		}
		s.Objects[index].CreateRequestedAt = ptrTime(l.now)
		return l.updateCapability(s, nil)
	})
}
func ptrTime(v time.Time) *time.Time { return &v }
func (j *Journal) CheckCapabilityObjectCreate(ctx context.Context, r Ref, d string, index int) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if e = l.capabilityFresh(s); e != nil {
			return e
		}
		if index < 0 || index >= len(s.Objects) || s.Objects[index].CreateRequestedAt == nil || s.Objects[index].ObservedAt != nil {
			return ErrUncertain
		}
		return nil
	})
}

// ObserveCapabilityObject is called only with an exact semantically
// validated provider object from the trusted capability controller. A
// replacement UID is rejected; observation is read-only recovery even
// after access is revoked or a new holder takes over.
func (j *Journal) ObserveCapabilityObject(ctx context.Context, r Ref, d string, index int, id kube.WorkspaceCapabilityObjectReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if index < 0 || index >= len(s.Objects) || !exactID(string(id.UID)) || s.Grant.RevokedAt != nil {
			return ErrUncertain
		}
		row := &s.Objects[index]
		if row.CreateRequestedAt == nil || row.DeleteRequestedAt != nil || row.AbsentAt != nil {
			return ErrUncertain
		}
		expected := row.Identity
		if row.ObservedAt != nil {
			if expected != id {
				return ErrUncertain
			}
			return nil
		}
		expected.UID = id.UID
		if expected != id {
			return ErrUncertain
		}
		for _, other := range s.Objects {
			if other.Identity.UID == id.UID {
				return ErrUncertain
			}
		}
		row.Identity = id
		row.ObservedAt = ptrTime(l.now)
		return l.updateCapability(s, nil)
	})
}

func (j *Journal) RequestCapabilityToken(ctx context.Context, r Ref, d string) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if e = l.capabilityFresh(s); e != nil {
			return e
		}
		for _, o := range s.Objects {
			if o.ObservedAt == nil {
				return ErrUncertain
			}
		}
		return l.updateCapability(s, map[string]any{"token_requested_at": l.now})
	})
}
func (j *Journal) CheckCapabilityToken(ctx context.Context, r Ref, d string) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if s.Grant.TokenRequestedAt == nil || s.Grant.TokenIssuedAt != nil || s.Grant.RevokeRequestedAt != nil {
			return ErrUncertain
		}
		return l.capabilityAuthorized(s.Plan)
	})
}

// ObserveCapabilityToken stores expiry only; the secret itself is never
// recorded. Lost issuance is not retryable on this generation. Rotate only
// after revocation and an independently verified negative access witness.
func (j *Journal) ObserveCapabilityToken(ctx context.Context, r Ref, d string, expiry time.Time) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if e = l.capabilityAuthorized(s.Plan); e != nil {
			return e
		}
		g := s.Grant
		if g.TokenRequestedAt == nil || g.TokenIssuedAt != nil || g.RevokeRequestedAt != nil || !expiry.After(l.now) || expiry.After(g.TokenRequestedAt.Add(11*time.Minute)) {
			return ErrUncertain
		}
		return l.updateCapability(s, map[string]any{"token_issued_at": l.now, "token_expires_at": expiry.UTC()})
	})
}

func (j *Journal) BeginCapabilityRevocation(ctx context.Context, r Ref, d string) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if s.Grant.RevokeRequestedAt != nil {
			return nil
		}
		// Objects without an external create intent are provably never
		// created by this grant. A requested but unobserved one is not.
		for i := range s.Objects {
			if s.Objects[i].CreateRequestedAt == nil {
				s.Objects[i].AbsentAt = ptrTime(l.now)
			}
		}
		return l.updateCapability(s, map[string]any{"revoke_requested_at": l.now})
	})
}
func (j *Journal) RequestCapabilityObjectDelete(ctx context.Context, r Ref, d string, index int, id kube.WorkspaceCapabilityObjectReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if s.Grant.RevokeRequestedAt == nil || s.Grant.RevokedAt != nil || index < 0 || index >= len(s.Objects) {
			return ErrUncertain
		}
		row := &s.Objects[index]
		if row.ObservedAt == nil || row.Identity != id || row.AbsentAt != nil || index+1 < len(s.Objects) && s.Objects[index+1].AbsentAt == nil {
			return ErrUncertain
		}
		if row.DeleteRequestedAt != nil {
			return nil
		}
		row.DeleteRequestedAt = ptrTime(l.now)
		return l.updateCapability(s, nil)
	})
}
func (j *Journal) CheckCapabilityObjectDelete(ctx context.Context, r Ref, d string, index int, id kube.WorkspaceCapabilityObjectReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if s.Grant.RevokeRequestedAt == nil || s.Grant.RevokedAt != nil || index < 0 || index >= len(s.Objects) {
			return ErrUncertain
		}
		row := s.Objects[index]
		if row.DeleteRequestedAt == nil || row.Identity != id || row.AbsentAt != nil {
			return ErrUncertain
		}
		return nil
	})
}
func (j *Journal) ObserveCapabilityObjectAbsent(ctx context.Context, r Ref, d string, index int, id kube.WorkspaceCapabilityObjectReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if s.Grant.RevokeRequestedAt == nil || index < 0 || index >= len(s.Objects) {
			return ErrUncertain
		}
		row := &s.Objects[index]
		if row.DeleteRequestedAt == nil || row.Identity != id {
			return ErrUncertain
		}
		if row.AbsentAt != nil {
			return nil
		}
		row.AbsentAt = ptrTime(l.now)
		return l.updateCapability(s, nil)
	})
}

// FinishCapabilityRevocation accepts only a trusted independently verified
// negative authorization witness after all exact objects are absent or
// proved never requested. No grant can be rotated or execution finalized
// until this durable evidence is recorded. The factory must verify actual
// access, not assume a binding delete instantly revoked cached rights.
type CapabilityRevocationVerifier func(*gorm.DB, CapabilityState, string) error

func (j *Journal) FinishCapabilityRevocation(ctx context.Context, r Ref, d, proof string, verify CapabilityRevocationVerifier) error {
	if !hashValid(proof, 32) || verify == nil {
		return ErrUncertain
	}
	return j.transaction(ctx, r, true, func(l *locked) error {
		s, e := l.capability(d)
		if e != nil {
			return e
		}
		if s.Grant.RevokeRequestedAt == nil {
			return ErrUncertain
		}
		for _, o := range s.Objects {
			if o.AbsentAt == nil {
				return ErrUncertain
			}
		}
		if s.Grant.RevokedAt != nil {
			if s.Grant.RevocationDigest != proof {
				return ErrUncertain
			}
			return nil
		}
		if e = verify(l.tx, s, proof); e != nil {
			return ErrUncertain
		}
		return l.updateCapability(s, map[string]any{"revoked_at": l.now, "revocation_digest": proof})
	})
}

// Retain reservation if the trusted control-plane authorization objects
// have not been independently revoked and positively removed.
func (l *locked) capabilitiesRevoked() error {
	all, e := l.capabilities()
	if e != nil {
		return e
	}
	for _, g := range all {
		if g.Grant.RevokedAt == nil {
			return ErrUncertain
		}
	}
	return nil
}
