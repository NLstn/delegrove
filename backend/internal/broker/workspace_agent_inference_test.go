package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// The synthetic provider's stage proof is intentionally separate from GitHub
// transport; actual HTTPS GitHub and phase transfer are covered by the stage
// handler tests. This exercises the real controller and agent TLS inference
// boundary over the exact durable workspace agent receipt.
func TestBrokerWorkspaceInferenceAgentBoundary(t *testing.T) {
	for _, mode := range []string{"plain", "jira-alice", "jira-bob", "jira-bob-large", "disconnected", "text-unconfigured", "text-missing", "text-tampered", "text-revoked", "text-revoked-after-pin"} {
		t.Run(mode, func(t *testing.T) { testBrokerWorkspaceAgentBoundary(t, mode) })
	}
}
func testBrokerWorkspaceAgentBoundary(t *testing.T, mode string) {
	var x *inferenceFixture
	var m *mcpFixture
	jira := mode != "plain"
	if jira {
		m = makeMCPFixture(t)
		x = m.inferenceFixture
	} else {
		x = makeInferenceFixture(t)
		small := "small"
		platform := env.PlatformPolicy{ID: "platform", Version: 2, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{small}, Defaults: env.Preferences{Model: &small}}
		if e := model.InstallEnvironmentBundle(x.f.db, model.EnvironmentBundle{Platform: &platform, Teams: []model.TeamEnvironment{{TeamID: x.f.alice.Team, Version: 2, AllowedModels: []string{small}}, {TeamID: x.f.bob.Team, Version: 2, AllowedModels: []string{small}}}}); e != nil {
			t.Fatal(e)
		}
	}
	scope, project, otherProject, credential := x.f.alice, "ALPHA", "BETA", jiraAliceFixturePAT
	if mode == "jira-bob" || mode == "jira-bob-large" {
		scope, project, otherProject, credential = x.f.bob, "BETA", "ALPHA", jiraBobFixturePAT
	}
	if mode == "disconnected" {
		if _, e := x.broker.Disconnect(t.Context(), scope, "jira-personal", 1); e != nil {
			t.Fatal(e)
		}
	}
	sourceBinding := artifact.GitHubBinding{UserID: 1, AppID: 9, InstallationID: 101, OwnerID: 10, RepositoryID: 1001, Owner: "alice", Repository: "project", Branch: "main"}
	modelAlias, sourceText, editedSource := "small", "private synthetic source alice\n", "DELEGROVE_WORKSPACE_UPDATED\n"
	var text *twoTeamTextFixture
	if mode == "jira-alice" || mode == "jira-bob-large" || strings.HasPrefix(mode, "text-") {
		text = makeTwoTeamTextFixture(t)
		alice, bob := twoTeamProfiles(t, x.f, "registry.example.test/runner@sha256:"+strings.Repeat("c", 64), text)
		profile := alice
		if mode == "jira-bob-large" {
			profile = bob
		}
		x.f.profile = model.Profile{}
		if e := x.f.db.Take(&x.f.profile, "id = ?", profile).Error; e != nil {
			t.Fatal(e)
		}
		if mode == "jira-alice" || mode == "jira-bob-large" {
			x.textAssetPilot.Store(true)
		}
	}
	if mode == "jira-bob-large" {
		x.twoTeamPilot.Store(true)
		sourceBinding = artifact.GitHubBinding{UserID: 2, AppID: 9, InstallationID: 202, OwnerID: 20, RepositoryID: 2002, Owner: "bob", Repository: "project", Branch: "main"}
		modelAlias, sourceText, editedSource = "large", "private synthetic source bob\n", "DELEGROVE_WORKSPACE_UPDATED_BOB\n"
	}

	f := &githubBrokerFixture{f: x.f, a: makeSourceRepo(t, sourceBinding)}
	prompt := "Fixed disposable source task"
	if mode == "jira-alice" || mode == "jira-bob-large" {
		prompt = "Read synthetic Jira issue " + project + "-42 using the approved tool, then report it."
	}
	ref := f.claimPrompt(t, scope, f.a, f.a.commit, prompt)
	phaseCA := makeWorkloadCA(t)
	authority, e := workspace.NewPhaseAuthority(phaseCA.cert, phaseCA.key)
	if e != nil {
		t.Fatal(e)
	}
	j, r, stage, stageTLS := prepareWorkspaceStage(t, f, ref, authority)
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(j.RequestActivate(ctx, r, stage))
	must(j.ConfirmActivation(ctx, r, stage))
	must(j.RequestPhaseSecret(ctx, r, stage))
	leaf, e := x509.ParseCertificate(stageTLS.Certificate[0])
	must(e)
	fp := sha256.Sum256(leaf.Raw)
	secret := kube.WorkspacePhaseSecretReceipt{Name: stage.Name + "-transfer", UID: types.UID(uuid.NewString()), CertificateDigest: hex.EncodeToString(fp[:]), DataDigest: strings.Repeat("a", 64)}
	must(j.ObservePhaseSecret(ctx, r, stage, secret))
	authReq := httptest.NewRequest("GET", "https://fixture/workspace", nil)
	authReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, phaseCA.cert}}}
	cred, e := authority.Verifier().Authenticate(authReq)
	must(e)
	ev := workspace.TransferEvidence{Identity: stage, TransferID: uuid.New(), GitTree: f.a.tree, WireSHA256: strings.Repeat("f", 64), Files: 1, ContentBytes: 10}
	selectedScope := scope
	verify := func(_ *gorm.DB, scope model.Scope, session uuid.UUID, _ string, _ workspace.TransferEvidence) error {
		if scope != selectedScope || session != r.SessionID {
			return workspace.ErrUncertain
		}
		return nil
	}
	adminBroker := x.broker
	controlJournal := j
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		controlDB, _ := processControlDB(t, x.f.db)
		private, e := newBroker(controlDB, x.broker.vault, x.broker.policy, x.broker.http.Transport)
		must(e)
		private.github = x.broker.github
		x.broker = private
		controlJournal = workspace.New(controlDB)
	}
	must(controlJournal.RecordTransfer(ctx, r, workspace.SenderProof, ev, verify))
	must(controlJournal.RecordAuthenticatedTransfer(ctx, cred, workspace.ReceiverProof, ev, verify))
	now := time.Now().UTC().Truncate(time.Microsecond)
	stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: stage.Name, UID: types.UID(stage.PodUID)}, PlanDigest: stage.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-stage", StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: "Succeeded", Reason: "Completed"}
	raw, _ := json.Marshal(stop)
	d := sha256.Sum256(raw)
	stop.Digest = hex.EncodeToString(d[:])
	journalDigest, e := j.ObserveProviderStop(ctx, r, stage, stop)
	must(e)
	must(j.RequestPhaseSecretRemoval(ctx, r, stage, stop, secret))
	must(j.ObservePhaseSecretRemoved(ctx, r, stage, stop, secret))
	must(j.ObserveAbsent(ctx, r, stage, journalDigest))
	workloadCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t)
	if mode == "text-missing" {
		must(os.Remove(text.path(text.alpha[1])))
	}
	if mode == "text-tampered" {
		must(os.WriteFile(text.path(text.alpha[1]), []byte("synthetic changed skill"), 0600))
	}
	if mode == "text-revoked" {
		p := text.policy
		p.Version++
		for i := range p.Assets {
			if p.Assets[i].Ref == text.alpha[0].Ref {
				p.Assets[i].Revoked = true
			}
		}
		must(model.InstallEnvironmentBundle(x.f.db, model.EnvironmentBundle{Platform: &p}))
	}
	var inputHandler http.Handler
	if text != nil && mode != "text-unconfigured" {
		inputHandler, e = x.broker.WorkspaceAgentInputControllerHandlerWithText(controllerCA.cert, text.catalog)
	} else {
		inputHandler, e = x.broker.WorkspaceAgentInputControllerHandler(controllerCA.cert)
	}
	must(e)
	inputServer := httptest.NewUnstartedServer(inputHandler)
	inputServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	inputServer.StartTLS()
	defer inputServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(inputServer.Certificate())
	inputClient, e := NewControllerClient(inputServer.URL, roots, workloadCA.pool, controllerCredential(t, controllerCA, r.Binding, r.HolderID))
	must(e)
	defer inputClient.Close()
	input, e := inputClient.WorkspaceAgentInput(ctx, r)
	if mode == "disconnected" || strings.HasPrefix(mode, "text-") && mode != "text-revoked-after-pin" {
		if e == nil || len(input) != 0 {
			t.Fatal("unavailable or revoked selected asset returned agent input")
		}
		var row model.ExecutionWorkspace
		must(x.f.db.Take(&row, "execution_id = ?", r.ExecutionID).Error)
		if row.AgentInputDigest != "" || row.AgentJiraEnabled {
			t.Fatal("failed preflight pinned input")
		}
		return
	}
	must(e)
	defer clear(input)
	row, _, e := j.Inspect(ctx, r)
	must(e)
	pin, e := workspace.PinnedAgentInput(row)
	must(e)
	parsed, e := runner.DecodeWorkspaceAgentInput(input, pin.Digest)
	must(e)
	if pin.JiraEnabled != jira || parsed.JiraEnabled != jira || parsed.Resolution.Manifest.ModelAlias != modelAlias {
		t.Fatal("wrong durable Jira selection")
	}

	if text != nil {
		expected := text.alpha
		if scope == x.f.bob {
			expected = text.beta
		}
		if !reflect.DeepEqual(parsed.TextAssets, expected) {
			t.Fatal("controller selected wrong scoped text")
		}
		foreign, e := NewControllerClient(inputServer.URL, roots, workloadCA.pool, controllerCredential(t, controllerCA, r.Binding, uuid.New()))
		must(e)
		defer foreign.Close()
		if raw, e := foreign.WorkspaceAgentInput(ctx, r); e == nil || len(raw) != 0 {
			t.Fatal("foreign holder read scoped text")
		}
		// A mutable catalog file must not change the pinned input on retry.
		changed := text.path(expected[1])
		must(os.WriteFile(changed, []byte("synthetic changed content"), 0600))
		if raw, e := inputClient.WorkspaceAgentInput(ctx, r); e == nil || len(raw) != 0 {
			t.Fatal("tampered catalog replay accepted")
		}
		must(os.WriteFile(changed, []byte(expected[1].Content), 0600))
		replay, e := inputClient.WorkspaceAgentInput(ctx, r)
		must(e)
		if !bytes.Equal(replay, input) {
			t.Fatal("exact catalog replay changed immutable input")
		}
		clear(replay)
	}

	plan := workspace.PhasePlan{Phase: workspace.Agent, Name: workspace.ExpectedPhaseName(r.ExecutionID, r.Fence, workspace.Agent), Digest: strings.Repeat("b", 64), RunSeconds: 60}
	agent := stage
	agent.Phase = workspace.Agent
	agent.Name = plan.Name
	agent.PlanDigest = plan.Digest
	agent.PodUID = uuid.NewString()
	must(j.PlanPhase(ctx, r, plan))
	must(j.RequestPhaseCreate(ctx, r, plan))
	must(j.ObservePod(ctx, r, agent))
	agentRef := ExecutionRef{ExecutionID: r.ExecutionID, SessionID: r.SessionID, HolderID: r.HolderID, Fence: r.Fence, PodUID: agent.PodUID, Binding: r.Binding}
	if mode == "text-revoked-after-pin" {
		p := text.policy
		p.Version++
		for i := range p.Assets {
			if p.Assets[i].Ref == text.alpha[1].Ref {
				p.Assets[i].Revoked = true
			}
		}
		must(model.InstallEnvironmentBundle(x.f.db, model.EnvironmentBundle{Platform: &p}))
		if raw, e := inputClient.WorkspaceAgentInput(ctx, r); e == nil || len(raw) != 0 {
			t.Fatal("revoked pinned text replay accepted")
		}
		if e := j.RequestActivate(ctx, r, agent); e == nil {
			t.Fatal("revoked text allowed gated agent activation")
		}
		var phase model.WorkspacePhase
		must(x.f.db.Take(&phase, "execution_id = ? AND phase = ?", r.ExecutionID, workspace.Agent).Error)
		if phase.ActivationRequestedAt != nil || phase.ActivatedAt != nil {
			t.Fatal("revoked text advanced activation evidence")
		}
		return
	}
	// The receipt is already provisioned but the gate is not observed open.
	if _, e = x.broker.IssueInferenceTicket(ctx, agentRef, "litellm-personal"); e == nil {
		t.Fatal("preactivation inference")
	}
	must(j.RequestActivate(ctx, r, agent))
	must(j.ConfirmActivation(ctx, r, agent))
	wrong := agentRef
	wrong.PodUID = stage.PodUID
	if _, e = x.broker.IssueInferenceTicket(ctx, wrong, "litellm-personal"); e == nil {
		t.Fatal("stage got inference")
	}
	if _, e = x.broker.Mint(ctx, agentRef, "litellm-personal", "models"); e == nil {
		t.Fatal("generic workspace grant enabled")
	}
	if _, e = x.broker.IssueJiraFixtureTicket(ctx, agentRef, "litellm-personal"); e == nil {
		t.Fatal("fixture Jira enabled for workspace")
	}
	provisioner, e := NewProvisioner(x.broker, workloadCA.cert, workloadCA.key, "litellm-personal")
	must(e)
	controller := httptest.NewUnstartedServer(provisioner.workspaceHandler())
	controller.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	controller.StartTLS()
	defer controller.Close()
	client := provisionFixtureClient(t, controller, controllerCredential(t, controllerCA, r.Binding, r.HolderID))
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	must(e)
	request := ProvisionRequest{ExecutionID: r.ExecutionID, SessionID: r.SessionID, Fence: r.Fence, PodUID: agent.PodUID, CSR: csr}
	sendProvision(t, client, controller.URL, "/internal/workloads/provision", request, 403)
	must(j.RequestAgentCredential(ctx, r, agent.PodUID))
	// Disposable metadata mutation only: a reserved mode must not gain
	// an ordinary provider ticket through the existing mTLS provisioner.
	if mode == "plain" {
		must(x.f.db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", r.ExecutionID).Update("agent_run_mode", env.WorkspaceInteractiveV1).Error)
		sendProvision(t, client, controller.URL, "/internal/workloads/provision", request, 403)
		must(x.f.db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", r.ExecutionID).Update("agent_run_mode", "").Error)
	}
	res := sendProvision(t, client, controller.URL, "/internal/workloads/provision", request, 200)
	sendProvision(t, client, controller.URL, "/internal/workloads/provision", request, 403)
	must(j.RequestPhaseSecret(ctx, r, agent))
	server := inferenceServer(t, x.broker, workloadCA)
	agentClient := inferenceClient(t, server, tls.Certificate{Certificate: [][]byte{res.Certificate, res.Issuer}, PrivateKey: key})
	response, e := proxyRequest(t, agentClient, server.URL, res.Ticket, "GET", "/v1/models", "")
	models := readProxy(t, response, e, 200)
	if mode == "plain" {
		must(x.f.db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", r.ExecutionID).Update("agent_run_mode", env.WorkspaceInteractiveV1).Error)
		response, e = proxyRequest(t, agentClient, server.URL, res.Ticket, "GET", "/v1/models", "")
		readProxy(t, response, e, 403)
		must(x.f.db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", r.ExecutionID).Update("agent_run_mode", "").Error)
	}
	replacement := inferenceClient(t, server, workloadCA.credential(t, agentRef))
	response, e = proxyRequest(t, replacement, server.URL, res.Ticket, "GET", "/v1/models", "")
	readProxy(t, response, e, 403)
	if !strings.Contains(models, `"id":"`+modelAlias+`"`) {
		t.Fatal("approved model missing")
	}
	response, e = proxyRequest(t, agentClient, server.URL, res.Ticket, "POST", "/v1/chat/completions", strings.Replace(chatBody, `"small"`, `"`+modelAlias+`"`, 1))
	readProxy(t, response, e, 200)
	if _, e = x.broker.MintJiraIssue(ctx, agentRef, "jira-personal", JiraIssueArgs{Key: project + "-42"}); e == nil {
		t.Fatal("generic workspace Jira grant enabled")
	}
	if !jira {
		mcpRPC(t, agentClient, server.URL, res.Ticket, rpcBody(1, "tools/list", "{}"), 403)
	} else {
		reads := x.f.v.readCount()
		mcpRPC(t, replacement, server.URL, res.Ticket, rpcBody(1, "tools/list", "{}"), 403)
		list := mcpRPC(t, agentClient, server.URL, res.Ticket, rpcBody(1, "tools/list", "{}"), 200)
		if !strings.Contains(list, project) || strings.Contains(list, otherProject) {
			t.Fatal("wrong workspace project catalog")
		}
		for _, body := range []string{issueBody(otherProject + "-1"), rpcBody(4, "tools/call", `{"name":"jira.write_issue","arguments":{"key":"ALPHA-1"}}`)} {
			out := mcpRPC(t, agentClient, server.URL, res.Ticket, body, 200)
			if !strings.Contains(out, `"error"`) && !strings.Contains(out, `"isError":true`) {
				t.Fatal("workspace unauthorized operation accepted")
			}
		}
		if m.calls.Load() != 0 || x.f.v.readCount() != reads {
			t.Fatal("workspace denied tool touched credential/provider")
		}
		out := mcpRPC(t, agentClient, server.URL, res.Ticket, issueBody(project+"-42"), 200)
		if !strings.Contains(out, "DELEGROVE_JIRA_SYNTHETIC") || !strings.Contains(out, `"isError":false`) || m.calls.Load() != 1 || m.unexpected.Load() != 0 {
			t.Fatal("workspace MCP did not read own issue")
		}
		expectedCalls := int64(1)
		if binary := os.Getenv("DELEGROVE_TEST_OPENCODE"); (mode == "jira-alice" || mode == "jira-bob-large") && binary != "" {
			// Actual pinned CLI against the same workspace-only mTLS
			// capability, not a separately issued fixture ticket.
			root, scratch := t.TempDir(), t.TempDir()
			must(os.MkdirAll(filepath.Join(root, "source", "nested"), 0700))
			file := filepath.Join(root, "source", "nested", "source.txt")
			must(os.WriteFile(file, []byte(sourceText), 0600))
			x.fixturePath.Store(file)
			var local [32]byte
			_, e = rand.Read(local[:])
			must(e)
			capability := base64.RawURLEncoding.EncodeToString(local[:])
			h, e := runner.InferenceBridge(server.URL, agentClient.Transport, runner.BridgeCredentials{LocalCapability: capability, JiraFixture: true, Ticket: func(context.Context) (string, error) { return res.Ticket, nil }})
			must(e)
			bridge := httptest.NewUnstartedServer(h)
			bridge.Listener.Close()
			bridge.Listener, e = net.Listen("tcp", "127.0.0.1:8081")
			must(e)
			bridge.Start()
			defer bridge.Close()
			x.mode.Store(8)
			runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			var out bytes.Buffer
			e = runner.RunWorkspaceAgent(runCtx, parsed, root, scratch, binary, capability, &out)
			cancel()
			x.mode.Store(0)
			if e != nil || !strings.Contains(out.String(), "Synthetic Jira tool result verified") || !strings.Contains(out.String(), "DELEGROVE_JIRA_SYNTHETIC") || !strings.Contains(out.String(), project+"-42") || strings.Contains(out.String(), capability) || strings.Contains(out.String(), jiraAliceFixturePAT) || strings.Contains(out.String(), jiraBobFixturePAT) || strings.Contains(out.String(), res.Ticket) {
				t.Fatalf("actual workspace CLI Jira round-trip failed: %v; verified=%t, calls=%d", e, strings.Contains(out.String(), "Synthetic Jira tool result verified"), m.calls.Load())
			}
			edited, e := os.ReadFile(file)
			must(e)
			if string(edited) != editedSource || !x.workspaceWrite.Load() || !x.workspaceEdited.Load() || x.chatCalls.Load() < 4 || mode == "jira-alice" && !x.alphaTextSeen.Load() || mode == "jira-bob-large" && !x.betaTextSeen.Load() {
				t.Fatal("actual workspace Jira and source tool sequence incomplete")
			}
			expectedCalls++
			if mode == "jira-bob-large" {
				var rows []model.InferenceAttempt
				must(x.f.db.Where("execution_id = ?", r.ExecutionID).Find(&rows).Error)
				var completed int
				for _, row := range rows {
					if row.OwnerID != scope.Owner || row.TeamID != scope.Team || row.ModelAlias != "large" || row.GatewayTarget != "gateway-large" || row.GatewayUser != "bob-upstream" || row.GatewayTeam != "beta" {
						t.Fatal("Bob's distinct model or gateway identity not preserved")
					}
					if row.State == "completed" {
						completed++
					}
				}
				if completed < 4 || m.aliceCalls.Load() != 0 || m.bobCalls.Load() != 2 {
					t.Fatal("Bob's actual CLI did not perform his own scoped calls")
				}
			}
		}
		var budget model.MCPBudget
		must(x.f.db.Take(&budget, "execution_id = ?", r.ExecutionID).Error)
		if budget.Calls != expectedCalls || budget.ActiveID != nil {
			t.Fatal("workspace MCP call budget mismatch")
		}
		var auditRows []model.MCPInvocation
		must(x.f.db.Where("execution_id = ?", r.ExecutionID).Find(&auditRows).Error)
		if int64(len(auditRows)) != expectedCalls {
			t.Fatal("wrong workspace audit count")
		}
		for _, a := range auditRows {
			if a.OwnerID != scope.Owner || a.TeamID != scope.Team || a.SessionID != r.SessionID || a.Fence != r.Fence || a.Tool != JiraGetIssueTool || a.Outcome != "succeeded" || a.FinishedAt == nil {
				t.Fatal("wrong private workspace audit scope or result")
			}
		}

		_, e = adminBroker.Put(ctx, scope, "jira-personal", 1, credential)
		must(e)
		reads = x.f.v.readCount()
		mcpRPC(t, agentClient, server.URL, res.Ticket, rpcBody(2, "tools/list", "{}"), 403)
		if x.f.v.readCount() != reads || m.calls.Load() != expectedCalls {
			t.Fatal("rotated Jira access used credential")
		}
	}
	// Mismatched durable receipt immediately denies even a correct token.
	must(x.f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", r.ExecutionID).Update("plan_digest", strings.Repeat("0", 64)).Error)
	response, e = proxyRequest(t, agentClient, server.URL, res.Ticket, "GET", "/v1/models", "")
	readProxy(t, response, e, 403)
	must(x.f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", r.ExecutionID).Update("plan_digest", plan.Digest).Error)
	te := workspace.TerminalEvidence{Identity: agent, ProviderDigest: strings.Repeat("c", 64), ContainerID: "synthetic-agent", NodeName: "fixture-node", StartedAt: now, FinishedAt: time.Now().UTC(), Phase: "Succeeded", Reason: "Completed"}
	_, e = j.ObserveTerminal(ctx, r, te)
	must(e)
	response, e = proxyRequest(t, agentClient, server.URL, res.Ticket, "GET", "/v1/models", "")
	readProxy(t, response, e, 403)
}
