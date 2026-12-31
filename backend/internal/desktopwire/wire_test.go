package desktopwire

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
)

var session = uuid.MustParse("80000000-0000-4000-8000-000000000001")
var execution = uuid.MustParse("80000000-0000-4000-8000-000000000002")

func TestPairRequestStrict(t *testing.T) {
	valid := `{"version":1,"type":"pair","sessionId":"` + session.String() + `","after":0}`
	out, e := DecodePairRequest([]byte(valid))
	if e != nil || out.SessionID != session || out.After != 0 {
		t.Fatal("canonical pair request rejected")
	}
	for _, raw := range []string{
		"", valid + " ", valid + valid, strings.Repeat("x", MaxPairFrame+1),
		strings.Replace(valid, `"type":"pair"`, `"type":"send"`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(valid, session.String(), uuid.Nil.String(), 1),
		strings.Replace(valid, `"after":0`, `"after":-1`, 1),
		strings.Replace(valid, `"after":0`, `"after":9007199254740992`, 1),
		strings.Replace(valid, `"after":0`, `"after":0,"ownerId":"someone"`, 1),
		strings.Replace(valid, `"after":0`, `"after":0,"teamId":"someone"`, 1),
		strings.Replace(valid, `"after":0`, `"after":0,"executionId":"someone"`, 1),
		strings.Replace(valid, `"after":0`, `"after":0,"url":"https://runner.example.test"`, 1),
	} {
		if _, e := DecodePairRequest([]byte(raw)); e == nil {
			t.Fatal("malformed or over-scoped pair accepted")
		}
	}
}

func TestReadOnlyServerFrames(t *testing.T) {
	challenge, e := EncodeChallenge(session, "01234567", 120)
	if e != nil || strings.Contains(string(challenge), "token") || !strings.Contains(string(challenge), `"code":"01234567"`) {
		t.Fatal("invalid challenge frame")
	}
	for _, c := range []string{"1234", "1234567x", "123456789", "12\n45678"} {
		if _, e := EncodeChallenge(session, c, 120); e == nil {
			t.Fatal("invalid challenge code accepted")
		}
	}
	for _, seconds := range []int{0, -1, 301} {
		if _, e := EncodeChallenge(session, "01234567", seconds); e == nil {
			t.Fatal("invalid challenge lifetime accepted")
		}
	}
	if _, e := EncodeApproval(session, uuid.Nil, 60); e == nil {
		t.Fatal("approval without exact execution")
	}
	for _, seconds := range []int{0, -1, MaxLiveSeconds + 1} {
		if _, e := EncodeApproval(session, execution, seconds); e == nil {
			t.Fatal("unbounded active approval accepted")
		}
	}
	if raw, e := EncodeApproval(session, execution, MaxLiveSeconds); e != nil || !strings.Contains(string(raw), `"expiresIn":900`) {
		t.Fatal("bounded active approval denied")
	}
	if _, e := EncodeControl("provider secret or arbitrary error"); e == nil {
		t.Fatal("untyped terminal frame accepted")
	}
	page := mw.ReplayResponse{LastSequence: 4, Items: []mw.ReplayItem{{Sequence: 3, Kind: "assistant.completed", Text: "safe synthetic reply"}, {Sequence: 4, Kind: "assistant.completed", Text: "second reply"}}}
	raw, e := EncodeReplay(session, execution, 2, page)
	var decoded Replay
	if e != nil || json.Unmarshal(raw, &decoded) != nil || decoded.SessionID != session || decoded.ExecutionID != execution || decoded.After != 2 || len(decoded.Page.Items) != 2 {
		t.Fatal("invalid authorized replay frame")
	}
	if _, e = EncodeReplay(session, execution, 1, page); e == nil {
		t.Fatal("cursor discontinuity accepted")
	}
	page.Items[0].Kind = "tool.raw"
	if _, e = EncodeReplay(session, execution, 2, page); e == nil {
		t.Fatal("raw tool frame accepted")
	}
	page = mw.ReplayResponse{ReplayFloor: 5, LastSequence: 6, Gap: true, Items: []mw.ReplayItem{}}
	if _, e = EncodeReplay(session, execution, 2, page); e != nil {
		t.Fatal("explicit replay gap rejected")
	}
	page.LastSequence = MaxSafeSequence + 1
	if _, e = EncodeReplay(session, execution, 2, page); e == nil {
		t.Fatal("unrepresentable cursor accepted")
	}
	// A page that violates the serialized transport budget must fail even
	// when each individually projected event is valid.
	page = mw.ReplayResponse{LastSequence: 16, Items: []mw.ReplayItem{}}
	for i := int64(1); i <= 16; i++ {
		page.Items = append(page.Items, mw.ReplayItem{Sequence: i, Kind: "assistant.completed", Text: strings.Repeat("<", 65536)})
	}
	if _, e = EncodeReplay(session, execution, 0, page); e == nil {
		t.Fatal("oversized encoded frame accepted")
	}
}
