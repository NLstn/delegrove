package broker

// Test-only queue construction: the public API still refuses workspace
// assignment. After native OData admission and immutable snapshot creation,
// ONLY the disposable fixture moves its own known synthetic queued session
// into the isolated workspace partition. No production dispatch is enabled.
import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

type liveTeamCase struct {
	Ref                                                                 workspace.Ref
	Scope                                                               model.Scope
	Repo                                                                sourceRepo
	ProfileID                                                           uuid.UUID
	ModelAlias, GatewayTarget, GatewayUser, GatewayTeam, IssueKey, Edit string
	CreatedAt                                                           time.Time
}

// Distinct own profiles, distinct allowable models, same approved Jira tool
// type with separate per-user credential/project mappings.
func twoTeamProfiles(t *testing.T, f *brokerFixture, image string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	small, large := "small", "large"
	a, b := uuid.New(), uuid.New()
	asset := env.AssetRef{Kind: env.MCP, Name: "test-jira", Digest: "sha256:" + strings.Repeat("b", 64)}
	platform := env.PlatformPolicy{ID: "platform", Version: 2, Image: image, CLI: env.OpenCodeVersion, AllowedModels: []string{small, large}, Assets: []env.Approval{{Ref: asset, Binding: "jira-broker", CredentialName: "jira-personal"}}, Defaults: env.Preferences{Model: &small, MCP: []env.AssetRef{asset}}}
	teams := []model.TeamEnvironment{
		{TeamID: f.alice.Team, Version: 2, AllowedModels: []string{small}, Defaults: env.Preferences{Model: &small}},
		{TeamID: f.bob.Team, Version: 2, AllowedModels: []string{large}, Defaults: env.Preferences{Model: &large}},
	}
	profiles := []model.PersonalEnvironment{
		{ProfileID: a, OwnerID: f.alice.Owner, Name: "Alice synthetic", Version: 1, Preferences: env.Preferences{Model: &small}},
		{ProfileID: b, OwnerID: f.bob.Owner, Name: "Bob synthetic", Version: 1, Preferences: env.Preferences{Model: &large}},
	}
	combinedMust(t, model.InstallEnvironmentBundle(f.db, model.EnvironmentBundle{Platform: &platform, Teams: teams, Profiles: profiles}))
	return a, b
}
func liveTeamCases(f *githubBrokerFixture, aliceProfile, bobProfile uuid.UUID) (liveTeamCase, liveTeamCase) {
	return liveTeamCase{Scope: f.f.alice, Repo: f.a, ProfileID: aliceProfile, ModelAlias: "small", GatewayTarget: "gateway-small", GatewayUser: "alice-upstream", GatewayTeam: "alpha", IssueKey: "ALPHA-42", Edit: "DELEGROVE_WORKSPACE_UPDATED\n"},
		liveTeamCase{Scope: f.f.bob, Repo: f.b, ProfileID: bobProfile, ModelAlias: "large", GatewayTarget: "gateway-large", GatewayUser: "bob-upstream", GatewayTeam: "beta", IssueKey: "BETA-42", Edit: "DELEGROVE_WORKSPACE_UPDATED_BOB\n"}
}
func queueLiveTeamCase(t *testing.T, f *githubBrokerFixture, c liveTeamCase, binding string, holder uuid.UUID) liveTeamCase {
	t.Helper()
	if !model.ValidExecutionBinding(binding) || holder == uuid.Nil || c.ProfileID == uuid.Nil || !((c.Scope == f.f.alice && c.Repo.binding == f.a.binding) || (c.Scope == f.f.bob && c.Repo.binding == f.b.binding)) {
		t.Fatal("only exact disposable fixture principals and repositories")
	}
	prompt := fmt.Sprintf("Read synthetic Jira issue %s using the approved tool, then read nested/source.txt, replace its contents with %s followed by a newline, and report both results.", c.IssueKey, strings.TrimSuffix(c.Edit, "\n"))
	body, e := json.Marshal(map[string]string{"Title": "Synthetic source", "Prompt": prompt, "Repository": "https://github.com/" + c.Repo.binding.Owner + "/" + c.Repo.binding.Repository, "RepositoryCommit": c.Repo.commit, "TeamID": c.Scope.Team.String(), "ProfileID": c.ProfileID.String()})
	combinedMust(t, e)
	var session model.Session
	combinedMust(t, json.Unmarshal(f.f.request(t, c.Scope, "POST", "/odata/Sessions", string(body), 201), &session))
	if session.Status != model.Queued || session.ExecutionAdapter == model.WorkspaceAdapter || session.EnvironmentDigest == "" || session.ProfileID != c.ProfileID || session.Model != c.ModelAlias || !c.Scope.Owns(&session) {
		t.Fatal("native fixture admission or frozen model incorrect")
	}
	var execution model.Execution
	combinedMust(t, f.f.db.Take(&execution, "session_id = ?", session.ID).Error)
	if execution.Status != model.Queued || execution.OwnerID == nil || *execution.OwnerID != c.Scope.Owner || execution.TeamID == nil || *execution.TeamID != c.Scope.Team {
		t.Fatal("fixture execution not queued in expected scope")
	}
	res := f.f.db.Model(&model.Session{}).Where("id = ? AND status = ? AND owner_id = ? AND team_id = ?", session.ID, model.Queued, c.Scope.Owner, c.Scope.Team).Updates(map[string]any{"execution_adapter": model.WorkspaceAdapter, "execution_binding": binding})
	combinedMust(t, res.Error)
	if res.RowsAffected != 1 {
		t.Fatal("fixture adapter assignment was not exact")
	}
	c.Ref = workspace.Ref{ExecutionID: execution.ID, SessionID: session.ID, HolderID: holder, Fence: 1, Binding: binding}
	c.CreatedAt = session.CreatedAt
	var count int64
	combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", execution.ID).Count(&count).Error)
	if count != 0 {
		t.Fatal("fixture precreated worker lease")
	}
	frozen, e := model.CheckSessionEnvironment(f.f.db, session.ID, c.Scope)
	combinedMust(t, e)
	if frozen.Manifest.ModelAlias != c.ModelAlias || len(frozen.Manifest.MCP) != 1 || frozen.Manifest.MCP[0].CredentialName != "jira-personal" {
		t.Fatal("incorrect immutable environment")
	}
	return c
}

func TestWorkspaceTwoTeamFixtureAdmission(t *testing.T) {
	x := makeMCPFixture(t)
	x.f.b = x.broker
	f := makeGitHubBrokerFixtureOn(t, x.f)
	alice, bob := twoTeamProfiles(t, x.f, "registry.example.test/runner@sha256:"+strings.Repeat("c", 64))
	a, b := liveTeamCases(f, alice, bob)
	holder := uuid.New()
	a = queueLiveTeamCase(t, f, a, f.f.bind, holder)
	b = queueLiveTeamCase(t, f, b, f.f.bind, holder)
	if a.ProfileID == b.ProfileID || a.Ref.ExecutionID == b.Ref.ExecutionID || a.Scope.Team == b.Scope.Team {
		t.Fatal("fixture identities not distinct")
	}
	for _, pair := range []struct{ owner, foreign liveTeamCase }{{a, b}, {b, a}} {
		path := "/odata/Sessions(" + pair.owner.Ref.SessionID.String() + ")"
		f.f.request(t, pair.foreign.Scope, "GET", path, "", 404)
		f.f.request(t, pair.owner.Scope, "GET", path, "", 200)
		f.f.request(t, pair.foreign.Scope, "POST", path+"/Delegrove.Cancel", "{}", 404)
		f.f.request(t, pair.owner.Scope, "POST", path+"/Delegrove.Cancel", "{}", 204)
		var u model.ExecutionUsage
		combinedMust(t, f.f.db.Take(&u, "execution_id = ?", pair.owner.Ref.ExecutionID).Error)
		if u.EndReason != model.UsageCancelledBeforeClaim || u.ReservedAt != nil || u.OwnerID != pair.owner.Scope.Owner || u.TeamID != pair.owner.Scope.Team || u.AllocatedMicros == nil || *u.AllocatedMicros != 0 {
			t.Fatal("queued cancellation allocated resources or wrong attribution")
		}
	}
}
