package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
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
	x := makeInferenceFixture(t)
	f := &githubBrokerFixture{f: x.f, a: makeSourceRepo(t, artifact.GitHubBinding{UserID: 1, AppID: 9, InstallationID: 101, OwnerID: 10, RepositoryID: 1001, Owner: "alice", Repository: "project", Branch: "main"})}
	ref := f.claim(t, x.f.alice, f.a, f.a.commit)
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
	verify := func(_ *gorm.DB, scope model.Scope, session uuid.UUID, _ string, _ workspace.TransferEvidence) error {
		if scope != x.f.alice || session != r.SessionID {
			return workspace.ErrUncertain
		}
		return nil
	}
	must(j.RecordTransfer(ctx, r, workspace.SenderProof, ev, verify))
	must(j.RecordAuthenticatedTransfer(ctx, cred, workspace.ReceiverProof, ev, verify))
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
	workloadCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t)
	provisioner, e := NewProvisioner(x.broker, workloadCA.cert, workloadCA.key, "litellm-personal")
	must(e)
	controller := httptest.NewUnstartedServer(provisioner.Handler())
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
	res := sendProvision(t, client, controller.URL, "/internal/workloads/provision", request, 200)
	sendProvision(t, client, controller.URL, "/internal/workloads/provision", request, 403)
	must(j.RequestPhaseSecret(ctx, r, agent))
	server := inferenceServer(t, x.broker, workloadCA)
	agentClient := inferenceClient(t, server, tls.Certificate{Certificate: [][]byte{res.Certificate, res.Issuer}, PrivateKey: key})
	response, e := proxyRequest(t, agentClient, server.URL, res.Ticket, "GET", "/v1/models", "")
	models := readProxy(t, response, e, 200)
	replacement := inferenceClient(t, server, workloadCA.credential(t, agentRef))
	response, e = proxyRequest(t, replacement, server.URL, res.Ticket, "GET", "/v1/models", "")
	readProxy(t, response, e, 403)
	if !strings.Contains(models, "small") {
		t.Fatal("approved model missing")
	}
	response, e = proxyRequest(t, agentClient, server.URL, res.Ticket, "POST", "/v1/chat/completions", chatBody)
	readProxy(t, response, e, 200)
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
