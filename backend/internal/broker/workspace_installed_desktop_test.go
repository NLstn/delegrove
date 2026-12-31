package broker

// Existing disposable installed-workspace fixture, never a production
// assignment. Use actual port-forwarded TLS, genuine synthetic OIDC login
// cookies, owner-scoped browser approval and the private signed replay
// client; no separate native authorization or fake transcript.
import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/desktopwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func (a *installedAPI) verifyInstalledDesktop(t *testing.T, ctx context.Context, db *gorm.DB, f *githubBrokerFixture, owner, foreign liveTeamCase) {
	t.Helper()
	if !a.directTLS || a.base != installedPublicOrigin || a.client.Transport == nil {
		t.Fatal("not an installed direct TLS Desktop qualification")
	}
	live, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	transport, ok := a.client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected installed native TLS transport")
	}
	nativeTransport := transport.Clone()
	nativeTransport.MaxResponseHeaderBytes = 8192
	defer nativeTransport.CloseIdleConnections()
	nativeHTTP := &http.Client{Transport: nativeTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	dial := func(headers http.Header) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(live, "wss://"+strings.TrimPrefix(a.base, "https://")+"/desktop/conversation", &websocket.DialOptions{HTTPClient: nativeHTTP, HTTPHeader: headers, Subprotocols: []string{"delegrove.desktop.v1"}, CompressionMode: websocket.CompressionDisabled})
	}
	for _, header := range []http.Header{{"Cookie": []string{"synthetic=only"}}, {"Authorization": []string{"Bearer synthetic-only"}}, {"Origin": []string{installedPublicOrigin}}} {
		c, res, e := dial(header)
		if c != nil {
			_ = c.CloseNow()
		}
		if e == nil || res == nil || res.StatusCode != 403 {
			t.Fatal("installed gateway accepted browser or credential header")
		}
	}
	c, _, e := dial(nil)
	combinedMust(t, e)
	defer c.CloseNow()
	pair, e := json.Marshal(desktopwire.PairRequest{Version: 1, Type: "pair", SessionID: owner.Ref.SessionID, After: 0})
	combinedMust(t, e)
	combinedMust(t, c.Write(live, websocket.MessageText, pair))
	kind, raw, e := c.Read(live)
	combinedMust(t, e)
	var challenge desktopwire.Challenge
	combinedMust(t, json.Unmarshal(raw, &challenge))
	clear(raw)
	if kind != websocket.MessageText || challenge.Type != "challenge" || challenge.ChallengeID == uuid.Nil || len(challenge.Code) != 8 {
		t.Fatal("installed native challenge missing")
	}
	previewBody, e := json.Marshal(map[string]string{"challengeId": challenge.ChallengeID.String()})
	combinedMust(t, e)
	previewPath, approvePath := "/desktop/pairing/preview", "/desktop/pairing/approve"
	denied, _ := a.requestBody(t, "POST", previewPath, a.ownerCookie(foreign), foreign.Scope.Team, previewBody, 403)
	if bytes.Contains(denied, []byte(owner.Ref.SessionID.String())) || bytes.Contains(denied, []byte(owner.Ref.ExecutionID.String())) {
		t.Fatal("installed foreign native preview leaked target")
	}
	raw, _ = a.requestBody(t, "POST", previewPath, a.ownerCookie(owner), owner.Scope.Team, previewBody, 200)
	var reviewed struct {
		SessionID    uuid.UUID `json:"sessionId"`
		ExecutionID  uuid.UUID `json:"executionId"`
		Title        string    `json:"title"`
		ReviewDigest string    `json:"reviewDigest"`
	}
	combinedMust(t, json.Unmarshal(raw, &reviewed))
	clear(raw)
	if reviewed.SessionID != owner.Ref.SessionID || reviewed.ExecutionID != owner.Ref.ExecutionID || reviewed.Title == "" || len(reviewed.ReviewDigest) != 64 {
		t.Fatal("installed owner native preview not exact")
	}
	approvalBody, e := json.Marshal(map[string]string{"challengeId": challenge.ChallengeID.String(), "comparisonCode": challenge.Code, "reviewDigest": reviewed.ReviewDigest})
	combinedMust(t, e)
	challenge.Code = ""
	a.requestBody(t, "POST", approvePath, a.ownerCookie(foreign), foreign.Scope.Team, approvalBody, 403)
	a.requestBody(t, "POST", approvePath, a.ownerCookie(owner), owner.Scope.Team, approvalBody, 204)
	clear(approvalBody)
	kind, raw, e = c.Read(live)
	combinedMust(t, e)
	var approved desktopwire.Approval
	combinedMust(t, json.Unmarshal(raw, &approved))
	clear(raw)
	if kind != websocket.MessageText || approved.Type != "approved" || approved.SessionID != owner.Ref.SessionID || approved.ExecutionID != owner.Ref.ExecutionID || approved.ExpiresIn < 60 || approved.ExpiresIn > desktopwire.MaxLiveSeconds {
		t.Fatal("installed native approval not exact")
	}
	kind, raw, e = c.Read(live)
	combinedMust(t, e)
	var replay desktopwire.Replay
	combinedMust(t, json.Unmarshal(raw, &replay))
	clear(raw)
	if kind != websocket.MessageText || replay.Type != "replay" || replay.SessionID != owner.Ref.SessionID || replay.ExecutionID != owner.Ref.ExecutionID || replay.After != 0 || replay.Page.Gap || !replay.Page.Valid(0) || len(replay.Page.Items) != 2 || replay.Page.Items[0].Text != interactivePilotEdited || replay.Page.Items[1].Text != interactivePilotFinished {
		t.Fatal("actual installed native reply differs from signed owner journal")
	}
	// Both routes share one owner slot, even though the direct TLS listener
	// carries native WebSocket and ordinary browser SSE.
	req, e := http.NewRequestWithContext(live, http.MethodGet, a.base+managementBrowserPath(owner)+"/stream", nil)
	combinedMust(t, e)
	req.AddCookie(a.ownerCookie(owner))
	req.Header.Set("X-Delegrove-Team", owner.Scope.Team.String())
	req.Header.Set("Accept", "text/event-stream")
	res, e := a.client.Do(req)
	combinedMust(t, e)
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatal("installed native stream bypassed shared owner SSE capacity", res.StatusCode)
	}
	// Recheck signed private source authority on every frame. This switches
	// ONLY the existing synthetic provider fixture, not user data.
	f.mode.Store("revoked")
	defer f.mode.Store("")
	if _, raw, e = c.Read(live); e == nil || live.Err() != nil {
		clear(raw)
		t.Fatal("installed native stream delivered a frame after synthetic source revoke")
	}
	_ = c.CloseNow()
	deadline := time.Now().Add(8 * time.Second)
	for {
		var n int64
		combinedMust(t, db.Model(&model.DesktopPairingAttempt{}).Where("id=?", challenge.ChallengeID).Count(&n).Error)
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("installed native pairing cleanup not observed")
		}
		time.Sleep(25 * time.Millisecond)
	}
	f.mode.Store("")
	page := a.installedManagementReplay(t, owner, 0)
	if len(page.Items) != 2 || page.Items[1].Text != interactivePilotFinished {
		t.Fatal("fresh installed owner read after restore failed")
	}
	t.Log("Actual chart-installed direct TLS Desktop pairing: foreign denied, signed owner replay, shared SSE capacity and source revocation cleanup verified")
}
