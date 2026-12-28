package model

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	odata "github.com/nlstn/go-odata"
	"gorm.io/gorm"
)

type runnerModeContextKey struct{}
type executionAdapterContextKey struct{}
type executionAssignment struct{ Adapter, Binding string }

const DemoAdapter = "demo"
const KubernetesProbeAdapter = "kubernetes-probe"

// KubernetesOpenCodeAdapter is reserved for the isolated integration fixture.
// The production server and worker do not enable this partition yet.
const KubernetesOpenCodeAdapter = "kubernetes-opencode"

var sandboxBindingPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func ValidExecutionBinding(binding string) bool { return sandboxBindingPattern.MatchString(binding) }
func ValidSharedAssignment(adapter, binding string) bool {
	return (adapter == DemoAdapter && binding == "") || ((adapter == KubernetesProbeAdapter || adapter == KubernetesOpenCodeAdapter) && ValidExecutionBinding(binding))
}

// WithExecutionAdapter assigns a trusted server-selected queue partition.
func WithExecutionAdapter(ctx context.Context, adapter, binding string) context.Context {
	return context.WithValue(ctx, executionAdapterContextKey{}, executionAssignment{adapter, binding})
}

type admissionContextKey struct{}
type environmentRejectionKey struct{}

// WithEnvironmentRejection lets the HTTP boundary translate only the typed
// trusted approval rejection after the native creation transaction rolls back.
func WithEnvironmentRejection(ctx context.Context, reject func()) context.Context {
	return context.WithValue(ctx, environmentRejectionKey{}, reject)
}

// WithAdmission installs the trusted, server-owned shared create policy in the
// native go-odata transaction. The model cannot depend on the quota service.
type AdmissionFunc func(*gorm.DB, *Session, Scope) error

func WithAdmission(ctx context.Context, admit AdmissionFunc) context.Context {
	return context.WithValue(ctx, admissionContextKey{}, admit)
}

// WithRunnerMode attaches trusted server configuration, never a client claim.
func WithRunnerMode(ctx context.Context, mode string) context.Context {
	return context.WithValue(ctx, runnerModeContextKey{}, mode)
}

var publicRepo = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+(?:\.git)?$`)

func ValidateRepository(url string) bool {
	return len(url) <= 250 && publicRepo.MatchString(url) && !strings.HasSuffix(url, "/..") && !strings.HasSuffix(url, "/.")
}

func (s *Session) ODataBeforeCreate(ctx context.Context, _ *http.Request) error {
	s.Title = strings.TrimSpace(s.Title)
	s.Prompt = strings.TrimSpace(s.Prompt)
	if s.Title == "" || len(s.Title) > 200 || s.Prompt == "" || len(s.Prompt) > 16000 || s.ProfileID == uuid.Nil || !ValidateRepository(s.Repository) {
		return &odata.HookError{StatusCode: http.StatusBadRequest, Code: "InvalidInput", Message: "Provide a title, prompt, profile ID and an HTTPS GitHub repository."}
	}
	mode, ok := ctx.Value(runnerModeContextKey{}).(string)
	if !ok || (mode != "demo" && mode != "docker" && mode != "shared") {
		return &odata.HookError{StatusCode: http.StatusInternalServerError, Code: "RunnerUnavailable", Message: "Runner mode is not configured."}
	}
	scope, ok := RequestScope(ctx)
	if !ok || !scope.Valid() || (mode == "shared") == scope.Local() {
		return &odata.HookError{StatusCode: 403, Code: "Forbidden", Message: "Team access required."}
	}
	if s.RepositoryCommit != "" && (scope.Local() || !env.ValidateCommit(s.RepositoryCommit)) {
		return &odata.HookError{StatusCode: 400, Code: "InvalidRepositoryCommit", Message: "Specify an exact Git commit ID."}
	}
	if scope.Local() {
		s.OwnerID = nil
		s.TeamID = nil
	} else {
		if s.TeamID == nil || *s.TeamID != scope.Team {
			return &odata.HookError{StatusCode: 400, Code: "InvalidInput", Message: "Select your current team."}
		}
		s.OwnerID = &scope.Owner
		s.TeamID = &scope.Team
	}
	s.RunnerMode = mode
	s.ExecutionAdapter = mode
	s.ExecutionBinding = ""
	if mode == "shared" {
		assignment, ok := ctx.Value(executionAdapterContextKey{}).(executionAssignment)
		if !ok || !ValidSharedAssignment(assignment.Adapter, assignment.Binding) {
			return &odata.HookError{StatusCode: 500, Code: "RunnerUnavailable", Message: "Shared execution adapter is not configured."}
		}
		s.ExecutionAdapter = assignment.Adapter
		s.ExecutionBinding = assignment.Binding
	}
	return nil
}

// BeforeCreate uses the transaction owned by go-odata. Snapshot the profile
// and generate all server-owned state here, not from the transport payload.
func (s *Session) BeforeCreate(tx *gorm.DB) error {
	if s.RunnerMode != "demo" && s.RunnerMode != "docker" && s.RunnerMode != "shared" {
		return errors.New("invalid runner mode")
	}
	db := tx.Session(&gorm.Session{NewDB: true})
	scope := Scope{}
	if s.RunnerMode == "shared" {
		if !ValidSharedAssignment(s.ExecutionAdapter, s.ExecutionBinding) {
			return errors.New("invalid shared execution adapter")
		}
		if s.OwnerID == nil || s.TeamID == nil {
			return errors.New("shared session requires owner and team")
		}
		scope = Scope{Owner: *s.OwnerID, Team: *s.TeamID}
		if err := scope.CheckMembership(db, true); err != nil {
			return err
		}
	}
	var profile Profile
	if err := scope.Profiles(db).First(&profile, "id = ?", s.ProfileID).Error; err != nil {
		return err
	}
	if !scope.Local() {
		admit, ok := tx.Statement.Context.Value(admissionContextKey{}).(AdmissionFunc)
		if !ok || admit == nil {
			return errors.New("shared admission is not configured")
		}
		if err := admit(db, s, scope); err != nil {
			return err
		}
	} else {
		// Local development does not consume shared capacity.
		s.RunnerSize = ""
		s.CPUMilli = 0
		s.MemoryMiB = 0
		s.ScratchMiB = 0
		s.Processes = 0
		s.QueueReason = ""
	}
	s.ID = ID()
	s.ProfileVersion = profile.Version
	s.Model = profile.Model
	s.Status = Queued
	s.EnvironmentDigest = ""
	snapshot, err := compileEnvironment(db, s, scope, profile)
	if err != nil {
		if errors.Is(err, ErrEnvironmentUnavailable) {
			if reject, ok := tx.Statement.Context.Value(environmentRejectionKey{}).(func()); ok && reject != nil {
				reject()
			}
		}
		return err
	}
	s.environmentSnapshot = snapshot
	if scope.Local() {
		s.CreatedAt = time.Now()
	}
	s.UpdatedAt = s.CreatedAt
	return nil
}

// AfterCreate is a GORM hook, not an OData after-hook: an error here rolls back
// the session, execution and event together.
func (s *Session) AfterCreate(tx *gorm.DB) error {
	db := tx.Session(&gorm.Session{NewDB: true})
	if s.environmentSnapshot != nil {
		if err := quietEnvironmentDB(db).Create(s.environmentSnapshot).Error; err != nil {
			return err
		}
	}
	e := Execution{ID: ID(), SessionID: s.ID, OwnerID: s.OwnerID, TeamID: s.TeamID, Status: Queued}
	if err := db.Create(&e).Error; err != nil {
		return err
	}
	return Event(db, s.ID, e.ID, "status", "Session queued")
}
