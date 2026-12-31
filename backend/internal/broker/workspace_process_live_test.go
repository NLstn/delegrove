package broker

// This fixture runs only in the explicitly named hosted disposable kind
// cluster. It never uses an operator's current kubeconfig, runs a real user
// task, or makes an upstream provider write.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

const processWorkerBin = "/usr/local/bin/delegrove-fixture-workspace-worker"

func processControlIdentity(t *testing.T, ip net.IP) tls.Certificate {
	t.Helper()
	return processControlIdentityWithLifetime(t, ip, time.Hour, time.Hour)
}
func processControlIdentityWithLifetime(t *testing.T, ip net.IP, leafLifetime, caLifetime time.Duration) tls.Certificate {
	t.Helper()
	ca := makeWorkloadCAWithLifetime(t, caLifetime)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(913), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(leafLifetime), IPAddresses: []net.IP{ip}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	combinedMust(t, e)
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

func processRole(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var schema string
	combinedMust(t, db.Raw("SELECT current_schema()").Scan(&schema).Error)
	if !regexp.MustCompile(`^broker_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("not a disposable broker schema")
	}
	role := "workspace_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	pw := strings.ReplaceAll(uuid.NewString(), "-", "")
	// Only the generated disposable role and generated schema are SQL identifiers.
	if e := db.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + pw + "'").Error; e != nil {
		t.Fatal("cannot create disposable restricted role")
	}
	t.Cleanup(func() {
		if e := db.Exec("DROP OWNED BY " + role).Error; e != nil {
			t.Error("cannot drop fixture role grants")
		}
		if e := db.Exec("DROP ROLE " + role).Error; e != nil {
			t.Error("cannot drop fixture role")
		}
	})
	combinedMust(t, db.Exec("GRANT USAGE ON SCHEMA "+schema+" TO "+role).Error)
	raw, e := os.ReadFile("../../../scripts/workspace-worker-grants.sql")
	combinedMust(t, e)
	combinedMust(t, db.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(stripGrantComments(string(raw)), "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_worker", role)).Error; e != nil {
				return e
			}
		}
		return nil
	}))
	dsn, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	combinedMust(t, e)
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	dsn.User = url.UserPassword(role, pw)
	return dsn.String()
}

func stripGrantComments(raw string) []string {
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines[i] = ""
		}
	}
	return lines
}

func processProbeRoles(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, p kube.Policy, ns string) {
	t.Helper()
	_, e := admin.CoreV1().ServiceAccounts(ns).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "probe"}}, meta.CreateOptions{})
	combinedMust(t, e)
	objects, e := p.Objects(ns, "probe")
	combinedMust(t, e)
	// The policy objects already exist from the shared fixture setup.
	// Install only the explicitly rendered static probe RBAC.
	count := 0
	for _, o := range objects {
		switch v := o.(type) {
		case *rbac.Role:
			_, e = admin.RbacV1().Roles(v.Namespace).Create(ctx, v, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, e = admin.RbacV1().RoleBindings(v.Namespace).Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRole:
			_, e = admin.RbacV1().ClusterRoles().Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRoleBinding:
			_, e = admin.RbacV1().ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
		default:
			continue
		}
		combinedMust(t, e)
		count++
	}
	if count != 4 {
		t.Fatal("unexpected probe RBAC object count")
	}
}

func processNodeFile(t *testing.T, ctx context.Context, node, path string, b []byte) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", node, "sh", "-ec", `umask 077; cat > "$1"`, "fixture", path)
	cmd.Stdin = bytes.NewReader(b)
	if e := cmd.Run(); e != nil {
		t.Fatal("could not write protected fixture file")
	}
}

func runLiveWorkspaceProcess(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, allocation kube.WorkspacePlan, controlNS string, controlUID types.UID, audience string,
	ref workspace.Ref, client tls.Certificate, successorCredential func() tls.Certificate, successorHolder uuid.UUID, controlServerCA, controllerCA, workloadCA, phaseCA, transferCA, inferenceCA []byte,
	controlOrigin, transferImage, bridgeImage string, phaseIP, inferenceIP net.IP, f *githubBrokerFixture, x *inferenceFixture, results *artifact.ResultStore, receiptsPath string, first, second liveTeamCase) {
	t.Helper()
	node := os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROCESS_NODE")
	expected := "delegrove-workspace-ci-" + os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT") + "-control-plane"
	if successorCredential == nil || successorHolder == uuid.Nil || successorHolder == ref.HolderID || node != expected || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("unexpected disposable node")
	}
	processProbeRoles(t, ctx, admin, policy, controlNS)
	token := func(account string) string {
		t.Helper()
		made, e := admin.CoreV1().ServiceAccounts(controlNS).CreateToken(ctx, account, &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: combinedPtr(int64(1800))}}, meta.CreateOptions{})
		combinedMust(t, e)
		if made.Status.Token == "" || time.Until(made.Status.ExpirationTimestamp.Time) < 15*time.Minute {
			t.Fatal("short disposable login lifetime")
		}
		return made.Status.Token
	}
	probeToken, storageToken := token("probe"), token("provisioner")
	if probeToken == storageToken {
		t.Fatal("shared storage and verifier token")
	}
	raw, e := clientcmd.LoadFromFile(os.Getenv("DELEGROVE_WORKSPACE_LIVE_INTERNAL_KUBECONFIG"))
	combinedMust(t, e)
	expectedContext := "kind-" + strings.TrimSuffix(node, "-control-plane")
	if raw.CurrentContext != expectedContext || len(raw.Contexts) != 1 || len(raw.Clusters) != 1 || len(raw.AuthInfos) != 1 {
		t.Fatal("unexpected internal kubeconfig")
	}
	original, e := clientcmd.NewNonInteractiveClientConfig(*raw, expectedContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	combinedMust(t, e)
	u, e := url.Parse(original.Host)
	combinedMust(t, e)
	if u.Scheme != "https" || u.Hostname() != node || u.Port() != "6443" || original.Insecure || len(original.CAData) == 0 {
		t.Fatal("unexpected internal API origin")
	}
	binding, e := kube.InstallationBinding(policy, string(allocation.NamespaceUID), original.CAData)
	combinedMust(t, e)
	if binding != ref.Binding {
		t.Fatal("external/internal API binding mismatch")
	}
	cfg := clientapi.Config{CurrentContext: expectedContext, Contexts: map[string]*clientapi.Context{expectedContext: {Cluster: "fixture", AuthInfo: "probe"}}, Clusters: map[string]*clientapi.Cluster{"fixture": {Server: original.Host, CertificateAuthorityData: original.CAData}}, AuthInfos: map[string]*clientapi.AuthInfo{"probe": {Token: probeToken}}}
	rawCfg, e := clientcmd.Write(cfg)
	combinedMust(t, e)

	// Generated directory and exact process binary are private to the
	// disposable node; no admin kubeconfig or DB credentials are copied.
	dir := "/tmp/delegrove-workspace-process-" + strings.ReplaceAll(ref.ExecutionID.String(), "-", "")
	makeDir := exec.CommandContext(ctx, "docker", "exec", node, "mkdir", "-m", "700", dir)
	combinedMust(t, makeDir.Run())
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(c, "docker", "exec", node, "rm", "-rf", "--", dir).Run()
	}()
	write := func(name string, b []byte) string {
		p := dir + "/" + name
		processNodeFile(t, ctx, node, p, b)
		return p
	}
	pemCert := func(b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}) }
	clientKey, e := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	combinedMust(t, e)
	defer clear(clientKey)
	template := allocation
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	allow := strings.Split(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_ALLOW"), ",")
	deny := strings.Split(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_DENY"), ",")
	rawConfig, e := json.Marshal(map[string]any{
		"ExpectedBinding": ref.Binding, "Sandbox": policy, "ProbeKubeconfig": write("probe.yaml", rawCfg), "ProbeContext": expectedContext,
		"HostObservations": "/var/lib/delegrove-host-evidence/observations.jsonl", "AllowCanaries": allow, "DenyCanaries": deny, "StorageTemplate": template,
		"RunnerAPIOrigin": original.Host, "RunnerAPICAPath": write("api-ca.pem", original.CAData), "StorageTokenPath": write("storage-token", []byte(storageToken)),
		"TransferImage": transferImage, "TransferOrigin": "https://" + net.JoinHostPort(phaseIP.String(), "8443"), "TransferCAPath": write("transfer-ca.pem", transferCA),
		"BridgeImage": bridgeImage, "InferenceOrigin": "https://" + net.JoinHostPort(inferenceIP.String(), "8443"), "InferenceCAPath": write("inference-ca.pem", inferenceCA),
		"ControllerOrigin": controlOrigin, "ControllerServerCAPath": write("server-ca.pem", pemCert(controlServerCA)),
		"ControllerCertPath": write("client-cert.pem", pemCert(client.Certificate[0])), "ControllerKeyPath": write("client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKey})),
		"ControllerIssuerPath": write("controller-issuer.pem", pemCert(controllerCA)), "WorkloadIssuerPath": write("workload-issuer.pem", pemCert(workloadCA)), "PhaseIssuerPath": write("phase-issuer.pem", pemCert(phaseCA)),
		"ControlNamespace": controlNS, "ControlNamespaceUID": controlUID, "LeaseSeconds": 120, "RuntimeSeconds": 600, "APIQPS": 20, "APIBurst": 40,
	})
	combinedMust(t, e)
	configPath := write("worker.json", rawConfig)
	dsn := processRole(t, f.f.db)
	logFile, e := os.CreateTemp(t.TempDir(), "workspace-process-*.log")
	combinedMust(t, e)
	defer logFile.Close()
	pidFile := dir + "/worker.pid"
	var cmd *exec.Cmd
	var done chan error
	joined := true
	start := func() {
		t.Helper()
		if !joined {
			t.Fatal("cannot start a second fixture worker before first exit")
		}
		process := exec.CommandContext(ctx, "docker", "exec", "-e", "WORKSPACE_WORKER_DATABASE_URL", node, "sh", "-ec", `umask 077; echo $$ > "$1"; exec /usr/local/bin/delegrove-fixture-workspace-worker --config "$2" --confirm-disposable`, "fixture", pidFile, configPath)
		process.Env = append(os.Environ(), "WORKSPACE_WORKER_DATABASE_URL="+dsn)
		process.Stdout, process.Stderr = logFile, logFile
		combinedMust(t, process.Start())
		finished := make(chan error, 1)
		cmd, done, joined = process, finished, false
		go func() { finished <- process.Wait() }()
	}
	start()
	logText := func() string { b, _ := os.ReadFile(logFile.Name()); return string(b) }
	stop := func() {
		if joined {
			return
		}
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		// Stop only this exact compiled executable, never another node process.
		s := exec.CommandContext(c, "docker", "exec", node, "sh", "-ec", `if test -f "$1"; then p="$(cat "$1")"; case "$p" in (*[!0-9]*|"") exit 1;; esac; if test "$(readlink "/proc/$p/exe" 2>/dev/null || true)" = /usr/local/bin/delegrove-fixture-workspace-worker; then kill -TERM "$p"; fi; rm -f -- "$1"; fi`, "fixture", pidFile)
		if e := s.Run(); e != nil {
			t.Error("failed to stop exact disposable worker")
		}
		select {
		case e := <-done:
			joined = true
			if e != nil {
				t.Errorf("worker exit: %v\n%s", e, logText())
			}
		case <-c.Done():
			t.Error("disposable worker did not exit")
			_ = cmd.Process.Kill()
			<-done
			joined = true
		}
	}
	defer stop()

	// One actual private worker serves both teams in the same DB, namespace,
	// runner partition and provider fixture. Queue the second team and an
	// older additional Alice session late in the first collector phase so the
	// fair scheduling rule (rather than the two-minute aging override) must
	// give the unscheduled team its turn. Cancel the remaining queued session
	// through native OData while Bob owns the only live reservation.
	var waiting liveTeamCase
	var queued, cancelled bool
	poll := func(c liveTeamCase, isFirst bool) string {
		t.Helper()
		ref := c.Ref
		bridgeID := ""
		lastPhase := ""
		for {
			select {
			case e := <-done:
				joined = true
				t.Fatalf("worker stopped before result: %v\n%s", e, logText())
			case <-ctx.Done():
				t.Fatalf("worker fixture timed out\n%s", logText())
			default:
			}
			agentPod := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
			pod, e := admin.CoreV1().Pods(policy.Namespace).Get(ctx, agentPod, meta.GetOptions{})
			if e == nil {
				for _, status := range pod.Status.InitContainerStatuses {
					if status.Name == "inference-bridge" && status.ContainerID != "" {
						bridgeID = strings.TrimPrefix(status.ContainerID, "containerd://")
					}
				}
			} else if !apierrors.IsNotFound(e) {
				combinedMust(t, e)
			}
			if isFirst && !queued {
				var collector model.WorkspacePhase
				err := f.f.db.Take(&collector, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Collector).Error
				if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
					combinedMust(t, err)
				}
				if err == nil && collector.ActivatedAt != nil {
					waiting = queueLiveTeamCase(t, f, first, ref.Binding, ref.HolderID)
					second = queueLiveTeamCase(t, f, second, ref.Binding, ref.HolderID)
					if !waiting.CreatedAt.Before(second.CreatedAt) {
						t.Fatal("fairness fixture needs older queued Alice task")
					}
					queued = true
					t.Log("Two teams queued behind Alice's active collector; Alice's additional task is older")
				}
			}
			var lease model.WorkerLease
			e = f.f.db.Take(&lease, "execution_id = ?", ref.ExecutionID).Error
			if e == nil {
				if lease.HolderID != ref.HolderID || lease.Fence != ref.Fence || lease.Binding != ref.Binding || lease.OwnerID == nil || *lease.OwnerID != c.Scope.Owner || lease.TeamID == nil || *lease.TeamID != c.Scope.Team {
					var phases []model.WorkspacePhase
					combinedMust(t, f.f.db.Where("execution_id = ?", ref.ExecutionID).Find(&phases).Error)
					for _, p := range phases {
						t.Logf("phase %s: planned=%ds bound=%t activateRequested=%t activated=%t credentialRequested=%t secretRequested=%t absent=%t", p.Phase, p.RunSeconds, p.BoundAt != nil, p.ActivationRequestedAt != nil, p.ActivatedAt != nil, p.AgentCredentialRequestedAt != nil, p.SecretCreateRequestedAt != nil, p.AbsentAt != nil)
					}
					t.Fatalf("worker claim identity was not exact: holderMatch=%t fence=%d bindingMatch=%t\n%s", lease.HolderID == ref.HolderID, lease.Fence, lease.Binding == ref.Binding, logText())
				}
				if lease.Phase != lastPhase {
					t.Logf("Actual worker %s lease phase %s", c.GatewayTeam, lease.Phase)
					lastPhase = lease.Phase
				}
				if !isFirst && !cancelled {
					if !queued {
						t.Fatal("second team claimed without fixture queue")
					}
					var pending model.Session
					combinedMust(t, f.f.db.Take(&pending, "id = ?", waiting.Ref.SessionID).Error)
					var waitingLeases int64
					combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", waiting.Ref.ExecutionID).Count(&waitingLeases).Error)
					if pending.Status != model.Queued || waitingLeases != 0 {
						t.Fatal("older already-served team took the unscheduled team's fair turn")
					}
					var execution model.Execution
					combinedMust(t, f.f.db.Take(&execution, "id = ?", ref.ExecutionID).Error)
					if execution.StartedAt == nil || execution.StartedAt.Before(waiting.CreatedAt) || execution.StartedAt.Sub(waiting.CreatedAt) >= 2*time.Minute {
						t.Fatal("fairness fixture crossed the queue aging boundary")
					}
					f.f.request(t, second.Scope, "POST", "/odata/Sessions("+waiting.Ref.SessionID.String()+")/Delegrove.Cancel", "{}", 404)
					f.f.request(t, waiting.Scope, "POST", "/odata/Sessions("+waiting.Ref.SessionID.String()+")/Delegrove.Cancel", "{}", 204)
					cancelled = true
					t.Log("Bob received the fair turn ahead of Alice's older queued task; Alice cancelled her own unclaimed task")
				}
				if lease.Phase == "terminal" {
					if lease.Result != model.Succeeded {
						t.Fatalf("worker %s terminal outcome %s\n%s", c.GatewayTeam, lease.Result, logText())
					}
					if isFirst && !queued {
						t.Fatal("did not observe first collector before terminal completion")
					}
					return bridgeID
				}
			} else if !errors.Is(e, gorm.ErrRecordNotFound) {
				combinedMust(t, e)
			}
			if queued {
				var active int64
				combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&active).Error)
				if active > 1 {
					t.Fatal("single private worker overlapped reservations")
				}
				if !isFirst && !cancelled {
					var count int64
					combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", waiting.Ref.ExecutionID).Count(&count).Error)
					if count != 0 {
						t.Fatal("older previously served team took fair turn")
					}
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	firstBridge := poll(first, true)
	secondBridge := poll(second, false)
	if !strings.Contains(logText(), "Synthetic verification passed") || !strings.Contains(logText(), "Disposable private workspace worker started") {
		t.Fatal("actual startup verification not observed")
	}
	if !x.workspaceWrite.Load() || !x.workspaceEdited.Load() || x.chatCalls.Load() < 8 || !cancelled {
		t.Fatal("actual two-team tool round trips or queued cancellation not observed")
	}
	idsA, usageA := verifyLiveTeamResult(t, ctx, admin, policy, node, f, results, first, second.Scope, firstBridge)
	idsB, usageB := verifyLiveTeamResult(t, ctx, admin, policy, node, f, results, second, first.Scope, secondBridge)
	if usageA.ReleasedAt.After(*usageB.ReservedAt) {
		t.Fatal("worker reserved second task before first cleanup released capacity")
	}
	var cancelledUsage model.ExecutionUsage
	combinedMust(t, f.f.db.Take(&cancelledUsage, "execution_id = ?", waiting.Ref.ExecutionID).Error)
	if cancelledUsage.EndReason != model.UsageCancelledBeforeClaim || cancelledUsage.Outcome != model.Cancelled || cancelledUsage.ReservedAt != nil || cancelledUsage.AllocatedMicros == nil || *cancelledUsage.AllocatedMicros != 0 || cancelledUsage.OwnerID != waiting.Scope.Owner || cancelledUsage.TeamID != waiting.Scope.Team {
		t.Fatal("queued cancellation charged compute or was attributed incorrectly")
	}
	var aliceCursor, bobCursor model.SchedulingCursor
	combinedMust(t, f.f.db.Take(&aliceCursor, "team_id = ? AND owner_id = ?", first.Scope.Team, uuid.Nil).Error)
	combinedMust(t, f.f.db.Take(&bobCursor, "team_id = ? AND owner_id = ?", second.Scope.Team, uuid.Nil).Error)
	if !aliceCursor.LastClaimedAt.Before(bobCursor.LastClaimedAt) {
		t.Fatal("durable fair scheduling cursors were not advanced in order")
	}
	// Only after proving the independent successful lifecycles, start
	// a fresh Alice execution and revoke her actual team membership while
	// the external inference stream is visibly pending.
	revoked := queueLiveTeamCase(t, f, first, ref.Binding, ref.HolderID)
	hold := newHeldInferenceFixture(revoked.Ref.ExecutionID)
	x.hold.Store(hold)
	idsRevoked := verifyRevokedLiveCase(t, ctx, admin, policy, node, f, results, first, second, revoked, hold, done, &joined, logText)
	// Another authorized Bob task demonstrates recovery from loss of the
	// actual coordinator process while its agent is still running. No
	// production process, clock manipulation or direct lease update.
	lost := queueLiveTeamCase(t, f, second, ref.Binding, ref.HolderID)
	lostHold := newHeldInferenceFixture(lost.Ref.ExecutionID)
	x.hold.Store(lostHold)
	lostBridge, leaseBefore := observeHeldLiveCase(t, ctx, admin, policy, f, lost, lostHold, done, &joined, logText)
	kill := exec.CommandContext(ctx, "docker", "exec", node, "sh", "-ec", `p="$(cat "$1")"; case "$p" in (*[!0-9]*|"") exit 1;; esac; test "$(readlink "/proc/$p/exe")" = /usr/local/bin/delegrove-fixture-workspace-worker; kill -KILL "$p"`, "fixture", pidFile)
	combinedMust(t, kill.Run())
	select {
	case err := <-done:
		joined = true
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 137 {
			t.Fatalf("fixture worker did not exit from exact SIGKILL: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("fixture worker did not exit after SIGKILL")
	case <-ctx.Done():
		t.Fatal("fixture timed out after SIGKILL")
	}
	// The process is gone and the original reservation still exists.
	checkDead := exec.CommandContext(ctx, "docker", "exec", node, "sh", "-ec", `p="$(cat "$1")"; case "$p" in (*[!0-9]*|"") exit 1;; esac; test "$(readlink "/proc/$p/exe" 2>/dev/null || true)" != /usr/local/bin/delegrove-fixture-workspace-worker; rm -- "$1"`, "fixture", pidFile)
	combinedMust(t, checkDead.Run())
	var abandoned model.WorkerLease
	combinedMust(t, f.f.db.Take(&abandoned, "execution_id = ?", lost.Ref.ExecutionID).Error)
	if abandoned.HolderID != ref.HolderID || abandoned.Fence != leaseBefore.Fence || abandoned.Phase != "executing" || abandoned.ExpiresAt.Before(leaseBefore.ExpiresAt) {
		t.Fatal("worker loss prematurely changed the live reservation")
	}
	originalExpiry := abandoned.ExpiresAt
	var prematureUsage int64
	combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Where("execution_id = ?", lost.Ref.ExecutionID).Count(&prematureUsage).Error)
	if prematureUsage != 0 {
		t.Fatal("process exit released capacity without cleanup")
	}
	// Refresh short-lived installation credentials only after the actual
	// original process exits. The successor has an independent controller
	// certificate/holder; the restricted DB role and installation are same.
	cfg.AuthInfos["probe"].Token = token("probe")
	newProbe, e := clientcmd.Write(cfg)
	combinedMust(t, e)
	write("probe.yaml", newProbe)
	write("storage-token", []byte(token("provisioner")))
	// Mint the successor's short-lived certificate only after the original
	// coordinator has actually exited. The earlier team tasks consumed much
	// of a certificate's 20-minute validity; the independent startup must
	// still have the full configured runtime+cleanup window. Never extend or
	// resurrect the old holder's credentials.
	successorClient := successorCredential()
	issuer, e := x509.ParseCertificate(controllerCA)
	combinedMust(t, e)
	proof, e := VerifyWorkspaceControllerIdentity(successorClient, issuer)
	combinedMust(t, e)
	if proof.Binding != ref.Binding || proof.HolderID != successorHolder || !proof.ExpiresAt.After(time.Now().Add(13*time.Minute)) {
		t.Fatal("fresh successor controller certificate lacks distinct holder or runtime window")
	}
	t.Log("Minted distinct successor controller credential after actual worker exit")
	newKey, e := x509.MarshalPKCS8PrivateKey(successorClient.PrivateKey)
	combinedMust(t, e)
	defer clear(newKey)
	write("client-cert.pem", pemCert(successorClient.Certificate[0]))
	write("client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: newKey}))
	start()
	idsLost := verifyLostLiveCase(t, ctx, admin, policy, node, f, results, lost, lostHold, lostBridge, successorHolder, originalExpiry, done, &joined, logText)
	if strings.Count(logText(), "Disposable private workspace worker started") != 2 {
		t.Fatal("actual successor startup was not observed")
	}
	stop()
	var count int64
	combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ? OR phase <> ?", waiting.Ref.ExecutionID, "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("unexpected live reservation or preclaim cancellation lease")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Count(&count).Error)
	if count != 5 {
		t.Fatal("not exactly one compute receipt per submitted task")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionArtifact{}).Count(&count).Error)
	if count != 2 {
		t.Fatal("cancelled task retained an artifact or completed artifact missing")
	}
	pods, e := admin.CoreV1().Pods(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	secrets, e := admin.CoreV1().Secrets(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(pods.Items) != 0 || len(secrets.Items) != 0 {
		t.Fatal("worker retained pods or secrets")
	}
	ids := append(append(append(idsA, idsB...), idsRevoked...), idsLost...)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatal("two sessions reused container identity")
		}
		seen[id] = true
	}
	if len(ids) != 14 || f.unexpected.Load() != 0 {
		t.Fatal("incorrect runtime evidence or unexpected upstream operation")
	}
	logLivePilotMeasurements(t, f.f.db, []struct {
		label     string
		execution uuid.UUID
	}{
		{"alpha-success", first.Ref.ExecutionID}, {"beta-success", second.Ref.ExecutionID}, {"preclaim-cancel", waiting.Ref.ExecutionID}, {"active-revoke", revoked.Ref.ExecutionID}, {"worker-lost", lost.Ref.ExecutionID},
	})
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(ids, "\n")+"\n"), 0600))
	t.Log("Actual private worker completed both teams' distinct source/Jira/model tasks, fair turn, owner-only artifacts, queued cancellation, active membership revocation, actual worker-loss recovery, exactly-once usage and exact grant/storage cleanup")
}

// Observe actual running workload identity and an already-authorized
// upstream request before deliberately changing access or stopping a worker.
func observeHeldLiveCase(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, f *githubBrokerFixture, c liveTeamCase, hold *heldInferenceFixture, done <-chan error, joined *bool, logText func() string) (string, model.WorkerLease) {
	t.Helper()
	r := c.Ref
	select {
	case <-hold.started:
	case e := <-done:
		*joined = true
		t.Fatalf("worker stopped before held inference: %v\n%s", e, logText())
	case <-ctx.Done():
		t.Fatalf("worker never reached held inference\n%s", logText())
	}
	var lease model.WorkerLease
	combinedMust(t, f.f.db.Take(&lease, "execution_id = ?", r.ExecutionID).Error)
	if lease.HolderID != r.HolderID || lease.Fence != r.Fence || lease.Binding != r.Binding || lease.Phase != "executing" || lease.OwnerID == nil || *lease.OwnerID != c.Scope.Owner || lease.TeamID == nil || *lease.TeamID != c.Scope.Team {
		t.Fatal("held provider call did not have an exact active lease")
	}
	pod, e := admin.CoreV1().Pods(policy.Namespace).Get(ctx, workspace.ExpectedPhaseName(r.ExecutionID, r.Fence, workspace.Agent), meta.GetOptions{})
	combinedMust(t, e)
	bridgeID := ""
	for _, status := range pod.Status.InitContainerStatuses {
		if status.Name == "inference-bridge" {
			bridgeID = strings.TrimPrefix(status.ContainerID, "containerd://")
		}
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(bridgeID) {
		t.Fatal("held inference was not in a real running bridge")
	}
	// Observe the broker's durable authorization and upstream call ID
	// before revoking so a connection that never reached streaming cannot
	// satisfy this fixture.
	waitReceipt := time.Now().Add(10 * time.Second)
	for {
		var n int64
		combinedMust(t, f.f.db.Model(&model.InferenceAttempt{}).Where("execution_id = ? AND state = ? AND gateway_call_id IS NOT NULL", r.ExecutionID, "authorized").Count(&n).Error)
		if n > 0 {
			break
		}
		if time.Now().After(waitReceipt) {
			t.Fatal("held request lacked durable active inference receipt")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return bridgeID, lease
}

func verifyRevokedLiveCase(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, results *artifact.ResultStore, first, second, revoked liveTeamCase, hold *heldInferenceFixture, done <-chan error, joined *bool, logText func() string, unrelated ...model.Scope) []string {
	t.Helper()
	r := revoked.Ref
	bridgeID, lease := observeHeldLiveCase(t, ctx, admin, policy, f, revoked, hold, done, joined, logText)
	operator := model.User{ID: uuid.New(), Issuer: "https://identity.example.test", Subject: "pilot-fixture-admin", Email: "pilot-fixture-admin@example.test", PlatformAdmin: true}
	combinedMust(t, f.f.db.Create(&operator).Error)
	accessStore := access.New(f.f.db)
	// Exercise the real restricted worker and TLS broker after an unrelated
	// authorization mutation. Require a later heartbeat and a still-open
	// provider stream before the actual membership revocation.
	other := second.Scope
	if len(unrelated) > 1 {
		t.Fatal("unexpected unrelated mutation scope")
	}
	if len(unrelated) == 1 {
		other = unrelated[0]
	}
	if other == revoked.Scope {
		t.Fatal("unrelated mutation shares revoked scope")
	}
	combinedMust(t, accessStore.SetManualRole(ctx, operator.ID, other.Team, other.Owner, model.TeamAdmin))
	combinedMust(t, accessStore.SetManualRole(ctx, operator.ID, other.Team, other.Owner, model.TeamAdmin))
	previousExpiry := lease.ExpiresAt
	waitHeartbeat := time.Now().Add(12 * time.Second)
	for {
		select {
		case <-hold.done:
			t.Fatal("unrelated team change stopped active provider")
		case <-ctx.Done():
			t.Fatal("fixture timed out before independent heartbeat")
		default:
		}
		combinedMust(t, f.f.db.Take(&lease, "execution_id = ?", r.ExecutionID).Error)
		if lease.Phase != "executing" || lease.Fence != r.Fence || lease.HolderID != r.HolderID {
			t.Fatal("unrelated team change disturbed active reservation")
		}
		if lease.ExpiresAt.After(previousExpiry) && time.Until(waitHeartbeat) < 9*time.Second {
			break
		}
		if time.Now().After(waitHeartbeat) {
			t.Fatal("no independent live heartbeat after unrelated change")
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Log("Actual private worker and held inference survived unrelated team change")
	combinedMust(t, accessStore.SetManualRole(ctx, operator.ID, revoked.Scope.Team, revoked.Scope.Owner, ""))
	callsAtRevocation := hold.calls.Load()
	if got, e := results.Get(ctx, first.Scope, first.Ref.ExecutionID); !errors.Is(e, artifact.ErrArtifactDenied) || len(got.Patch) != 0 {
		t.Fatal("revoked member retained access to previous patch")
	}
	if got, e := results.Get(ctx, second.Scope, second.Ref.ExecutionID); e != nil || !bytes.Contains(got.Patch, []byte(second.Edit)) {
		t.Fatal("revocation denied another team's previously authorized patch", e)
	}
	select {
	case <-hold.done:
	case <-time.After(15 * time.Second):
		t.Fatal("active provider did not stop after membership revocation")
	case <-ctx.Done():
		t.Fatal("fixture timed out during revocation")
	}
	t.Log("Actual held gateway request stopped and prior owner artifact access revoked")
	for {
		select {
		case e := <-done:
			*joined = true
			t.Fatalf("worker stopped before reclaim: %v\n%s", e, logText())
		case <-ctx.Done():
			t.Fatalf("worker failed to finish revoked execution\n%s", logText())
		default:
		}
		combinedMust(t, f.f.db.Take(&lease, "execution_id = ?", r.ExecutionID).Error)
		if lease.Phase == "terminal" {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if lease.HolderID != r.HolderID || lease.Binding != r.Binding || lease.Fence < r.Fence || lease.Result != model.Cancelled || lease.EndReason != model.UsageAccessRevoked {
		t.Fatalf("revoked lease has wrong terminal result %s / %s", lease.Result, lease.EndReason)
	}
	return verifyAbortedLiveCase(t, ctx, admin, policy, node, f, results, revoked, hold, bridgeID, callsAtRevocation, model.Cancelled, model.UsageAccessRevoked)
}

func verifyLostLiveCase(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, results *artifact.ResultStore, lost liveTeamCase, hold *heldInferenceFixture, bridgeID string, successorHolder uuid.UUID, originalExpiry time.Time, done <-chan error, joined *bool, logText func() string) []string {
	t.Helper()
	r := lost.Ref
	var lease model.WorkerLease
	seenOriginal, seenSuccessor := false, false
	var callsAtFence int64
	for {
		select {
		case e := <-done:
			*joined = true
			t.Fatalf("successor stopped before cleanup: %v\n%s", e, logText())
		case <-ctx.Done():
			t.Fatalf("successor did not reclaim after actual lease expiry\n%s", logText())
		default:
		}
		combinedMust(t, f.f.db.Take(&lease, "execution_id = ?", r.ExecutionID).Error)
		var serverNow time.Time
		combinedMust(t, f.f.db.Raw("SELECT clock_timestamp()").Scan(&serverNow).Error)
		if lease.HolderID == r.HolderID && lease.Fence == r.Fence {
			if seenSuccessor || !lease.ExpiresAt.Equal(originalExpiry) || lease.Phase != "executing" {
				t.Fatal("abandoned holder was modified or resurrected")
			}
			if serverNow.Before(originalExpiry) {
				seenOriginal = true
				var n int64
				combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Where("execution_id = ?", r.ExecutionID).Count(&n).Error)
				if n != 0 {
					t.Fatal("reservation released before actual expiry/cleanup")
				}
			}
		} else {
			if lease.HolderID != successorHolder || lease.Fence != r.Fence+1 || serverNow.Before(originalExpiry) || lease.Binding != r.Binding || (lease.Phase != "cleaning" && lease.Phase != "terminal") {
				t.Fatal("successor took unauthorized early/replayed launch ownership")
			}
			if !seenSuccessor {
				seenSuccessor = true
				callsAtFence = hold.calls.Load()
				t.Log("Actual expired lease was fenced by distinct successor for cleanup only")
			}
			if lease.Phase == "terminal" {
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !seenOriginal || !seenSuccessor || lease.Result != model.Failed || lease.EndReason != model.UsageWorkerLost {
		t.Fatalf("worker loss terminal result was not proven: %s / %s", lease.Result, lease.EndReason)
	}
	select {
	case <-hold.done:
	case <-time.After(5 * time.Second):
		t.Fatal("lost worker's provider stream remained active")
	case <-ctx.Done():
		t.Fatal("lost worker provider stream did not terminate")
	}
	ids := verifyAbortedLiveCase(t, ctx, admin, policy, node, f, results, lost, hold, bridgeID, callsAtFence, model.Failed, model.UsageWorkerLost)
	// The old and successor grants must both be accounted for. The
	// successor is never allowed to mint a new launch grant.
	var grants []model.WorkspaceCapabilityGrant
	combinedMust(t, f.f.db.Where("execution_id = ?", r.ExecutionID).Find(&grants).Error)
	oldGrant, newGrant := false, false
	for _, g := range grants {
		if g.Fence == r.Fence && g.HolderID == r.HolderID {
			oldGrant = true
		}
		if g.Fence == r.Fence+1 && g.HolderID == successorHolder {
			newGrant = true
			if g.Mode != kube.WorkspaceCleanupCapability {
				t.Fatal("recovered execution minted a launch grant")
			}
		}
	}
	if !oldGrant || !newGrant {
		t.Fatal("both actual holders' grant evidence was not retained")
	}
	var usage model.ExecutionUsage
	combinedMust(t, f.f.db.Take(&usage, "execution_id = ?", r.ExecutionID).Error)
	if usage.ReleasedAt.Before(originalExpiry) || usage.ReleasedAt.Equal(originalExpiry) {
		t.Fatal("lost worker reservation released before exact cleanup")
	}
	return ids
}

// No aborted outcome releases quota until exact phase/credential stops,
// storage reclaim and a terminal usage receipt have all been observed.
func verifyAbortedLiveCase(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, results *artifact.ResultStore, c liveTeamCase, hold *heldInferenceFixture, bridgeID string, callsAtFence int64, outcome, reason string) []string {
	t.Helper()
	r := c.Ref
	var e error
	var row model.ExecutionWorkspace
	combinedMust(t, f.f.db.Take(&row, "execution_id = ?", r.ExecutionID).Error)
	if row.OwnerID != c.Scope.Owner || row.TeamID != c.Scope.Team || row.LaunchHolderID != r.HolderID || row.LaunchFence != r.Fence || row.ClaimUID == "" || row.PVUID == "" || row.FinalizedAt == nil || row.AbortedAt == nil || row.ReclaimedAt == nil || row.ArtifactID != nil {
		t.Fatal("aborted execution finalized without exact abort/reclaim evidence")
	}
	var phases []model.WorkspacePhase
	combinedMust(t, f.f.db.Where("execution_id = ?", r.ExecutionID).Find(&phases).Error)
	if len(phases) != 2 {
		t.Fatal("aborted execution began a collector or lacked activated stage/agent")
	}
	ids := []string{bridgeID}
	for _, p := range phases {
		var stop kube.WorkspacePhaseStopReceipt
		combinedMust(t, json.Unmarshal([]byte(p.ProviderStopJSON), &stop))
		if p.TerminalObservedAt == nil || p.AbsentAt == nil || p.SecretRemovedAt == nil || stop.NodeName != node || (p.Phase == workspace.Agent && stop.SidecarDigest == "") || (p.Phase == workspace.Stage && !p.TerminalSuccess) {
			t.Fatal("aborted execution missing actual positive stop and secret-removal evidence")
		}
		ids = append(ids, strings.TrimPrefix(stop.ContainerID, "containerd://"))
	}
	for _, id := range ids {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(id) {
			t.Fatal("aborted execution lacks actual runtime container identity")
		}
	}
	var grants []model.WorkspaceCapabilityGrant
	combinedMust(t, f.f.db.Where("execution_id = ?", r.ExecutionID).Find(&grants).Error)
	if len(grants) == 0 {
		t.Fatal("no scoped capability evidence for aborted execution")
	}
	for _, g := range grants {
		if g.RevokedAt == nil || g.RevocationDigest == "" {
			t.Fatal("aborted execution released reservation before scoped capability revocation")
		}
	}
	if _, e = admin.CoreV1().PersistentVolumeClaims(policy.Namespace).Get(ctx, row.ClaimName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("aborted execution retained PVC")
	}
	if _, e = admin.CoreV1().PersistentVolumes().Get(ctx, row.PVName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("aborted execution retained PV")
	}
	var usage model.ExecutionUsage
	combinedMust(t, f.f.db.Take(&usage, "execution_id = ?", r.ExecutionID).Error)
	if usage.Outcome != outcome || usage.EndReason != reason || usage.OwnerID != c.Scope.Owner || usage.TeamID != c.Scope.Team || usage.ReservedAt == nil || usage.ReleasedAt.IsZero() || usage.AllocatedMicros == nil || *usage.AllocatedMicros <= 0 {
		t.Fatal("aborted execution lacked exactly attributed terminal compute usage")
	}
	var attempts []model.InferenceAttempt
	combinedMust(t, f.f.db.Where("execution_id = ?", r.ExecutionID).Find(&attempts).Error)
	if callsAtFence < 1 || hold.calls.Load() != callsAtFence || hold.ended.Load() != callsAtFence || int64(len(attempts)) < callsAtFence {
		t.Fatal("aborted execution retained or initiated upstream inference")
	}
	for _, attempt := range attempts {
		if attempt.State == "completed" || attempt.State == "authorized" || attempt.FinishedAt == nil || attempt.OwnerID != c.Scope.Owner || attempt.TeamID != c.Scope.Team {
			t.Fatal("aborted execution retained active or completed inference")
		}
	}

	if got, e := results.Get(ctx, c.Scope, r.ExecutionID); !errors.Is(e, artifact.ErrArtifactDenied) || len(got.Patch) != 0 {
		t.Fatal("aborted execution published an artifact")
	}
	t.Log("Actual aborted execution removed exact pods/secrets/storage, revoked grants and released compute once")
	return ids
}

func verifyLiveTeamResult(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, results *artifact.ResultStore, c liveTeamCase, foreign model.Scope, bridgeID string) ([]string, model.ExecutionUsage) {
	t.Helper()
	ref := c.Ref
	var row model.ExecutionWorkspace
	combinedMust(t, f.f.db.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
	if !row.AgentJiraEnabled || row.FinalizedAt == nil || row.ReclaimedAt == nil || row.ArtifactID == nil || row.ClaimUID == "" || row.PVUID == "" || row.OwnerID != c.Scope.Owner || row.TeamID != c.Scope.Team || row.AgentModelAlias != c.ModelAlias {
		t.Fatal("worker did not produce final durable allocation and artifact")
	}
	var phases []model.WorkspacePhase
	combinedMust(t, f.f.db.Where("execution_id = ?", ref.ExecutionID).Find(&phases).Error)
	if len(phases) != 3 {
		t.Fatal("worker did not complete all phases")
	}
	ids := []string{bridgeID}
	for _, p := range phases {
		var receipt kube.WorkspacePhaseStopReceipt
		combinedMust(t, json.Unmarshal([]byte(p.ProviderStopJSON), &receipt))
		if p.AbsentAt == nil || p.SecretRemovedAt == nil || p.TerminalObservedAt == nil || !p.TerminalSuccess || receipt.NodeName != node || (p.Phase == workspace.Agent && receipt.SidecarDigest == "") {
			t.Fatal("positive phase or cleanup evidence missing")
		}
		ids = append(ids, strings.TrimPrefix(receipt.ContainerID, "containerd://"))
	}
	for _, id := range ids {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(id) {
			t.Fatal("missing actual runtime container identity")
		}
	}
	var grants []model.WorkspaceCapabilityGrant
	combinedMust(t, f.f.db.Where("execution_id = ?", ref.ExecutionID).Find(&grants).Error)
	if len(grants) != 7 {
		t.Fatalf("expected seven scoped launch/cleanup grants, got %d", len(grants))
	}
	for _, g := range grants {
		if g.RevokedAt == nil || g.RevocationDigest == "" || g.TokenExpiresAt == nil {
			t.Fatal("result published before exact capability revocation")
		}
	}
	got, e := results.Get(ctx, c.Scope, ref.ExecutionID)
	combinedMust(t, e)
	foreignRepo, foreignIssue, expectedKey := f.b, "BETA-42", aliceKey
	if c.Scope == f.f.bob {
		foreignRepo, foreignIssue, expectedKey = f.a, "ALPHA-42", bobKey
	}
	ownSource := "private synthetic source " + c.Repo.binding.Owner
	foreignSource := "private synthetic source " + foreignRepo.binding.Owner
	if !bytes.Contains(got.Patch, []byte(ownSource)) || bytes.Contains(got.Patch, []byte(foreignSource)) || strings.Contains(got.TestOutput, foreignIssue) {
		t.Fatal("cross-team source or Jira content in result")
	}

	if got.BaseCommit != c.Repo.commit || got.BaseTree != c.Repo.tree || got.ResultTree == c.Repo.tree || !bytes.Contains(got.Patch, []byte(c.Edit)) || len(got.Changes) != 1 || got.Changes[0].Path != "nested/source.txt" || !strings.Contains(got.TestOutput, "Synthetic tool result verified") || !strings.Contains(got.TestOutput, "Synthetic Jira tool result verified") || !strings.Contains(got.TestOutput, "DELEGROVE_JIRA_SYNTHETIC") || !strings.Contains(got.TestOutput, c.IssueKey) || strings.Contains(got.TestOutput, jiraAliceFixturePAT) || strings.Contains(got.TestOutput, jiraBobFixturePAT) {
		t.Fatal("worker produced wrong candidate")
	}
	if _, e = results.Get(ctx, foreign, ref.ExecutionID); e == nil {
		t.Fatal("other team read worker artifact")
	}
	download := func(scope model.Scope, want int) []byte {
		req := httptest.NewRequest(http.MethodGet, "/artifacts/"+ref.ExecutionID.String()+"/patch", nil)
		req = req.WithContext(model.WithScope(req.Context(), scope))
		w := httptest.NewRecorder()
		results.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("artifact download status %d want %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	if !bytes.Equal(download(c.Scope, http.StatusOK), got.Patch) {
		t.Fatal("owner browser patch differs")
	}
	download(foreign, http.StatusNotFound)
	patchFile := filepath.Join(t.TempDir(), "worker.patch")
	combinedMust(t, os.WriteFile(patchFile, got.Patch, 0600))
	fixtureGit(t, c.Repo.root, "apply", "--index", patchFile)
	edited, e := os.ReadFile(filepath.Join(c.Repo.root, "nested", "source.txt"))
	combinedMust(t, e)
	if string(edited) != c.Edit || f.unexpected.Load() != 0 {
		t.Fatal("incorrect patch apply or unexpected upstream operation")
	}
	var inferenceRows []model.InferenceAttempt
	combinedMust(t, f.f.db.Where("execution_id = ?", ref.ExecutionID).Find(&inferenceRows).Error)
	completed := 0
	for _, a := range inferenceRows {
		if a.OwnerID != c.Scope.Owner || a.TeamID != c.Scope.Team || a.SessionID != ref.SessionID || a.GatewayUser != c.GatewayUser || a.GatewayTeam != c.GatewayTeam || a.ModelAlias != c.ModelAlias || a.GatewayTarget != c.GatewayTarget || a.GatewayKeyDigest != digestKey(expectedKey) {
			t.Fatal("incorrect inference attribution")
		}
		if a.State == "completed" && a.GatewayCallID != nil {
			completed++
		}
	}
	if completed < 4 {
		t.Fatal("missing durable inferred round trips")
	}
	if _, e = admin.CoreV1().PersistentVolumeClaims(policy.Namespace).Get(ctx, row.ClaimName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("worker retained PVC")
	}
	if _, e = admin.CoreV1().PersistentVolumes().Get(ctx, row.PVName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("worker retained PV")
	}
	var mcp model.MCPBudget
	combinedMust(t, f.f.db.Take(&mcp, "execution_id = ?", ref.ExecutionID).Error)
	if mcp.Calls != 1 || mcp.ActiveID != nil {
		t.Fatal("expected one completed scoped Jira operation")
	}
	var invocation model.MCPInvocation
	combinedMust(t, f.f.db.Take(&invocation, "execution_id = ?", ref.ExecutionID).Error)
	if invocation.OwnerID != c.Scope.Owner || invocation.TeamID != c.Scope.Team || invocation.SessionID != ref.SessionID || invocation.Fence != ref.Fence || invocation.Tool != JiraGetIssueTool || invocation.Outcome != "succeeded" || invocation.FinishedAt == nil {
		t.Fatal("missing scoped sanitized Jira audit receipt")
	}

	var usage model.ExecutionUsage
	combinedMust(t, f.f.db.Take(&usage, "execution_id = ?", ref.ExecutionID).Error)
	if usage.OwnerID != c.Scope.Owner || usage.TeamID != c.Scope.Team || usage.SessionID != ref.SessionID || usage.EndReason != model.UsageCompleted || usage.Outcome != model.Succeeded || usage.ReservedAt == nil || usage.WorkStartedAt == nil || usage.AllocatedMicros == nil || *usage.AllocatedMicros <= 0 || usage.QueueWaitMicros == nil || *usage.QueueWaitMicros < 0 {
		t.Fatal("missing or wrongly attributed compute usage receipt")
	}
	f.f.request(t, foreign, "GET", "/odata/Sessions("+ref.SessionID.String()+")", "", 404)
	f.f.request(t, c.Scope, "GET", "/odata/Sessions("+ref.SessionID.String()+")", "", 200)
	t.Logf("Actual %s result, scoped Jira/project and %s gateway receipts, exact patch and cap/storage cleanup verified", c.GatewayTeam, c.ModelAlias)
	return ids, usage
}

func TestWorkspaceProcessRoleFixture(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	// The installed worker grant script requires a managed schema, including
	// the read-only startup revision marker and operator views.
	admin, _ := brokerDBWithOwner(t, true)
	dsn := processRole(t, admin)
	worker, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("cannot connect using generated fixture role")
	}
	pool, e := worker.DB()
	combinedMust(t, e)
	defer pool.Close()
	var name string
	combinedMust(t, worker.Raw("SELECT current_user").Scan(&name).Error)
	if !strings.HasPrefix(name, "workspace_fixture_") {
		t.Fatal("unexpected restricted role")
	}
	combinedMust(t, model.RequireManagedSchema(worker))
	for _, q := range []string{"SELECT prompt FROM sessions", "SELECT 1 FROM workspace_capability_grants", "SELECT 1 FROM execution_artifacts", "SELECT 1 FROM credentials", "SELECT 1 FROM operator_operations", "SELECT 1 FROM operator_audit_events", "UPDATE schema_revisions SET revision=revision WHERE FALSE"} {
		var pg *pgconn.PgError
		if e = worker.Exec(q).Error; !errors.As(e, &pg) || pg.Code != "42501" {
			t.Fatalf("worker role did not deny %s", q)
		}
	}
	combinedMust(t, worker.Exec("SELECT id, repository_commit FROM sessions").Error)
}
