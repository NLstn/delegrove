package broker

// Installed browser-to-control qualification. No journal mutation or
// management authority is synthesized by the test. The browser presents an
// actual OIDC cookie to the installed API, which constructs the signed
// request using the dedicated chart Secret.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Dedicated management listener must never reuse the source GitHub relay
// or the existing phase/control Service IP in the installed kind fixture.
const installedManagementIP = "10.96.88.22"

func TestInstalledManagementServiceAddressesDistinct(t *testing.T) {
	if installedManagementIP == installedControlIP || installedManagementIP == installedGitHubIP || installedControlIP == installedGitHubIP {
		t.Fatal("installed fixture Service addresses overlap")
	}
}

type installedManagementFixture struct {
	serviceIP, apiNamespace, binding string
	restorable                       bool
	listener                         map[string]string
	clientCAPath                     string
	clientFiles                      map[string][]byte
}

func provisionInstalledManagementFixture(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, db *gorm.DB, role, trustedNS, binding string, control installedFiles) *installedManagementFixture {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !strings.HasPrefix(trustedNS, "delegrove-trusted-installed-") || !regexp.MustCompile(`^workspace_control_fixture_[a-f0-9]{32}$`).MatchString(role) {
		t.Fatal("not approved disposable management fixture")
	}
	svcs, e := admin.CoreV1().Services("").List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	for _, s := range svcs.Items {
		for _, ip := range append(s.Spec.ClusterIPs, s.Spec.ClusterIP) {
			if ip == installedManagementIP {
				t.Fatal("synthetic reserved management Service IP already in use")
			}
		}
	}
	combinedMust(t, db.Exec("GRANT SELECT ON management_login_sessions TO "+role).Error)
	m := &installedManagementFixture{serviceIP: installedManagementIP, apiNamespace: "delegrove-api-installed-" + strings.TrimPrefix(trustedNS, "delegrove-trusted-installed-"), binding: binding}
	issuer := makeWorkloadCAWithLifetime(t, 4*time.Hour)
	m.listener = control.listener(t, "owner-management", m.serviceIP, 9445, 9445)
	m.clientCAPath = control.put(t, "management-client-issuer.pem", installedPEMCert(issuer.cert.Raw))
	identity := managementTestIdentityWithLifetime(t, issuer, binding, 3*time.Hour)
	raw, e := x509.MarshalPKCS8PrivateKey(identity.PrivateKey.(*ecdsa.PrivateKey))
	combinedMust(t, e)
	defer clear(raw)
	m.clientFiles = map[string][]byte{"client.pem": append(installedPEMCert(identity.Certificate[0]), installedPEMCert(identity.Certificate[1])...), "client.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), "server-ca.pem": control[filepath.Base(m.listener["CAFile"])]}
	return m
}

// The worker has positive TCP access to the existing control port as a
// witness; the fourth Service/port must not be reachable from that exact
// Pod despite sharing the private namespace. The installed browser API
// separately provides the positive management-port witness.
func verifyInstalledManagementEgress(t *testing.T, ctx context.Context, kubeconfig, kubeContext, ns, pod, managementIP string) {
	t.Helper()
	kubectl := os.Getenv("DELEGROVE_WORKSPACE_LIVE_KUBECTL")
	if !filepath.IsAbs(kubectl) {
		t.Fatal("missing verified fixture kubectl")
	}
	probe := func(ip, port, want string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, kubectl, "--kubeconfig", kubeconfig, "--context", kubeContext, "-n", ns, "exec", pod, "--", "/bin/bash", "-ec", `if timeout 5 bash -c 'exec 3<>/dev/tcp/$1/$2' _ "$1" "$2" 2>/dev/null; then echo reached; else case "$?" in 1|124) echo denied;; *) exit 99;; esac; fi`, "_", ip, port)
		raw, e := cmd.Output()
		combinedMust(t, e)
		if strings.TrimSpace(string(raw)) != want {
			t.Fatalf("unexpected worker access to fixture port %s", port)
		}
	}
	probe(installedControlIP, "9444", "reached")
	probe(managementIP, "9445", "denied")
	t.Log("Actual installed worker TCP control route reachable; management Service denied by network policy")
}

func managementBrowserPath(c liveTeamCase) string {
	return fmt.Sprintf("/interactive/sessions/%s/executions/%s", c.Ref.SessionID, c.Ref.ExecutionID)
}
func (a *installedAPI) ownerCookie(c liveTeamCase) *http.Cookie {
	if c.GatewayTeam == "alpha" {
		return a.alice
	}
	if c.GatewayTeam == "beta" {
		return a.bob
	}
	return nil
}

// Admin reads are only readiness witnesses for deterministic fixture timing.
// Every actual owner operation must travel through the browser-facing API.
func (d *interactiveFixtureOwnerDrive) stepInstalledManagement(t *testing.T, ctx context.Context, db *gorm.DB, api *installedAPI, c, foreign liveTeamCase) {
	t.Helper()
	owner, bad := api.ownerCookie(c), api.ownerCookie(foreign)
	if owner == nil || bad == nil || ctx.Err() != nil {
		t.Fatal("missing installed OIDC browser identity")
	}
	base := managementBrowserPath(c)
	post := func(suffix string, p any, who *http.Cookie, team uuid.UUID) ([]byte, *http.Response) {
		t.Helper()
		raw, e := json.Marshal(p)
		combinedMust(t, e)
		return api.requestRaw(t, http.MethodPost, base+suffix, who, team, raw)
	}
	if d.decision == uuid.Nil {
		var pending int64
		combinedMust(t, db.Model(&model.InteractivePermission{}).Where("execution_id = ? AND decision_id IS NULL", c.Ref.ExecutionID).Count(&pending).Error)
		if pending == 0 {
			return
		}
		var initial int64
		combinedMust(t, db.Model(&model.InteractiveCommand{}).Where("execution_id = ? AND sequence = 1 AND state = ?", c.Ref.ExecutionID, "acknowledged").Count(&initial).Error)
		if initial != 1 {
			return
		}
		raw, _ := api.request(t, http.MethodGet, base+"/permissions", owner, c.Scope.Team, 200)
		var list mw.PendingPermissions
		combinedMust(t, json.Unmarshal(raw, &list))
		if !list.Valid() || len(list.Items) != 1 || len(list.Items[0].Resources) != 1 || list.Items[0].Resources[0] != "nested/source.txt" {
			t.Fatal("wrong installed owner permission projection")
		}
		p := list.Items[0]
		api.request(t, http.MethodGet, base+"/permissions", bad, foreign.Scope.Team, 403)
		api.request(t, http.MethodGet, base+"/permissions/"+p.ID.String(), bad, foreign.Scope.Team, 403)
		raw, _ = api.request(t, http.MethodGet, base+"/permissions/"+p.ID.String(), owner, c.Scope.Team, 200)
		var shown mw.Permission
		combinedMust(t, json.Unmarshal(raw, &shown))
		if !shown.Valid(p.ID) || len(shown.Resources) != 1 || shown.Resources[0] != p.Resources[0] {
			t.Fatal("installed permission changed")
		}
		id := uuid.New()
		suffix := "/permissions/" + p.ID.String() + "/decision"
		request := map[string]any{"id": id, "decision": "once"}
		_, denied := post(suffix, request, bad, foreign.Scope.Team)
		if denied.StatusCode != 403 {
			t.Fatal("foreign installed browser authorized permission")
		}
		raw, res := post(suffix, request, owner, c.Scope.Team)
		if res.StatusCode != 200 {
			t.Fatal("installed browser approval failed", res.StatusCode)
		}
		var decision mw.MessageStatus
		combinedMust(t, json.Unmarshal(raw, &decision))
		if !decision.Valid(id) || decision.Sequence != 2 || decision.State != "queued" {
			t.Fatal("wrong installed permission command receipt")
		}
		d.decision = id
		return
	}
	var ready model.InteractiveFinish
	e := db.Where("execution_id = ? AND state = ?", c.Ref.ExecutionID, "ready").Take(&ready).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return
	}
	combinedMust(t, e)
	if d.followup != uuid.Nil && ready.ReadyID == d.firstReady {
		return
	}
	raw, _ := api.request(t, http.MethodGet, base+"/finish", owner, c.Scope.Team, 200)
	var finish mw.FinishResponse
	combinedMust(t, json.Unmarshal(raw, &finish))
	if finish.Status == nil || finish.Status.State != "ready" {
		return
	}
	if !finish.Status.Valid() {
		t.Fatal("wrong installed finish projection")
	}
	page := api.installedManagementReplay(t, c, 0)
	if page.Gap || len(page.Items) == 0 {
		t.Fatal("empty interactive browser replay")
	}
	last := page.Items[len(page.Items)-1].Text
	if d.followup == uuid.Nil {
		if last != interactivePilotEdited {
			t.Fatal("wrong installed initial output")
		}
		d.firstReady = finish.Status.ReadyID
		id := uuid.New()
		request := mw.MessageRequest{ID: id, Text: interactivePilotFollowUp}
		_, denied := post("/messages", request, bad, foreign.Scope.Team)
		if denied.StatusCode != 403 {
			t.Fatal("foreign installed browser follow-up allowed")
		}
		raw, res := post("/messages", request, owner, c.Scope.Team)
		if res.StatusCode != 200 {
			t.Fatal("installed follow-up failed", res.StatusCode)
		}
		var message mw.MessageStatus
		combinedMust(t, json.Unmarshal(raw, &message))
		if !message.Valid(id) || message.Sequence != 3 || message.State != "queued" {
			t.Fatal("wrong installed follow-up receipt")
		}
		d.followup = id
		return
	}
	if finish.Status.ReadyID != d.firstReady {
		if last != interactivePilotFinished {
			t.Fatal("wrong installed follow-up output")
		}
		raw, _ := api.request(t, http.MethodGet, base+"/messages/"+d.followup.String(), owner, c.Scope.Team, 200)
		var status mw.MessageStatus
		combinedMust(t, json.Unmarshal(raw, &status))
		if !status.Valid(d.followup) || status.State != "acknowledged" || status.Sequence != 3 {
			t.Fatal("wrong installed follow-up status")
		}
		api.request(t, http.MethodGet, base+"/messages/"+d.followup.String(), bad, foreign.Scope.Team, 403)
		id := uuid.New()
		request := mw.FinishRequest{ReadyID: finish.Status.ReadyID, ID: id}
		_, denied := post("/finish", request, bad, foreign.Scope.Team)
		if denied.StatusCode != 403 {
			t.Fatal("foreign installed browser finish allowed")
		}
		raw, res := post("/finish", request, owner, c.Scope.Team)
		switch res.StatusCode {
		case 200:
			var accepted mw.FinishStatus
			combinedMust(t, json.Unmarshal(raw, &accepted))
			if !accepted.Valid() || accepted.ReadyID != request.ReadyID || accepted.RequestID == nil || *accepted.RequestID != id || accepted.State != "requested" {
				t.Fatal("wrong installed finish receipt")
			}
		case 403:
			// A fast physical stop can race the mandatory live post-check.
			// Require exact committed owner intent; do not treat a denied
			// HTTP reply as a positive receipt or send a different request.
			var durable model.InteractiveFinish
			combinedMust(t, db.Take(&durable, "execution_id = ?", c.Ref.ExecutionID).Error)
			if durable.ReadyID != request.ReadyID || durable.RequestID == nil || *durable.RequestID != id || (durable.State != "requested" && durable.State != "accepted") {
				t.Fatal("finish rejected without matching durable request")
			}
			t.Log("Installed owner finish committed; live post-check withheld receipt during positive stop")
		default:
			t.Fatal("installed finish failed", res.StatusCode)
		}
		d.finish = id
	}
}
func (a *installedAPI) installedManagementReplay(t *testing.T, c liveTeamCase, after int64) mw.ReplayResponse {
	t.Helper()
	raw, _ := a.request(t, http.MethodGet, managementBrowserPath(c)+fmt.Sprintf("/replay?after=%d", after), a.ownerCookie(c), c.Scope.Team, 200)
	var page mw.ReplayResponse
	combinedMust(t, json.Unmarshal(raw, &page))
	if !page.Valid(after) {
		t.Fatal("installed browser replay cursor invalid")
	}
	return page
}
func (a *installedAPI) verifyInstalledManagementRetained(t *testing.T, c, foreign liveTeamCase, followup uuid.UUID) {
	t.Helper()
	page := a.installedManagementReplay(t, c, 0)
	if page.Gap || len(page.Items) != 2 || page.Items[0].Text != interactivePilotEdited || page.Items[1].Text != interactivePilotFinished {
		t.Fatal("wrong installed retained browser replay")
	}
	page = a.installedManagementReplay(t, c, 1)
	if page.Gap || len(page.Items) != 1 || page.Items[0].Text != interactivePilotFinished {
		t.Fatal("wrong installed retained replay cursor")
	}
	path := managementBrowserPath(c)
	raw, _ := a.request(t, http.MethodGet, path+"/messages/"+followup.String(), a.ownerCookie(c), c.Scope.Team, 200)
	var status mw.MessageStatus
	combinedMust(t, json.Unmarshal(raw, &status))
	if !status.Valid(followup) || status.State != "acknowledged" {
		t.Fatal("retained owner command status invalid")
	}
	raw, _ = a.request(t, http.MethodGet, path+"/replay", a.ownerCookie(foreign), foreign.Scope.Team, 403)
	if bytes.Contains(raw, []byte(interactivePilotEdited)) {
		t.Fatal("foreign owner retained plaintext")
	}
	cmd, e := json.Marshal(mw.MessageRequest{ID: uuid.New(), Text: "must not run after stop"})
	combinedMust(t, e)
	a.requestBody(t, http.MethodPost, path+"/messages", a.ownerCookie(c), c.Scope.Team, cmd, 403)
}

// A real HTTP SSE response from the installed API through its private TLS
// management listener. Read just the first bounded authorized frame and keep
// the connection for the caller's independent revocation witness.
func (a *installedAPI) openInstalledManagementStream(t *testing.T, ctx context.Context, c liveTeamCase, after int64) (mw.ReplayResponse, *bufio.Reader, func()) {
	t.Helper()
	var page mw.ReplayResponse
	streamCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	req, e := http.NewRequestWithContext(streamCtx, http.MethodGet, a.base+managementBrowserPath(c)+"/stream", nil)
	if e != nil {
		cancel()
		t.Fatal("could not construct synthetic owner stream")
	}
	req.AddCookie(a.ownerCookie(c))
	req.Header.Set("X-Delegrove-Team", c.Scope.Team.String())
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Last-Event-ID", strconv.FormatInt(after, 10))
	res, e := a.client.Do(req)
	if e != nil {
		cancel()
		t.Fatal("installed owner stream did not open", e)
	}
	closeStream := func() { cancel(); res.Body.Close() }
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" || res.Header.Get("Cache-Control") != "no-store" {
		closeStream()
		t.Fatal("installed owner stream failed", res.StatusCode)
	}
	rd := bufio.NewReader(io.LimitReader(res.Body, 4<<20))
	idLine, e := rd.ReadString('\n')
	if e != nil || !strings.HasPrefix(idLine, "id: ") {
		closeStream()
		t.Fatal("missing installed journal stream ID")
	}
	sequence, e := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(idLine, "id: "), "\n"), 10, 64)
	if e != nil {
		closeStream()
		t.Fatal("invalid installed stream ID")
	}
	event, e := rd.ReadString('\n')
	if e != nil || event != "event: replay\n" {
		closeStream()
		t.Fatal("installed first stream event is not replay")
	}
	data, e := rd.ReadString('\n')
	if e != nil || !strings.HasPrefix(data, "data: ") || len(data) > mw.MaxBody+7 {
		closeStream()
		t.Fatal("invalid installed stream frame")
	}
	if e = json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(data, "data: "), "\n")), &page); e != nil || !page.Valid(after) || page.Gap || len(page.Items) == 0 || page.Items[len(page.Items)-1].Sequence != sequence {
		closeStream()
		t.Fatal("installed owner SSE replay page invalid")
	}
	blank, e := rd.ReadString('\n')
	if e != nil || blank != "\n" {
		closeStream()
		t.Fatal("invalid installed SSE boundary")
	}
	return page, rd, closeStream
}
