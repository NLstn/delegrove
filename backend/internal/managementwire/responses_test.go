package managementwire

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

func TestBoundedManagementReplay(t *testing.T) {
	page := interactive.ReplayPage{ReplayFloor: 0, LastSequence: 32}
	// Worst case for JSON escaping; a single valid bounded event always
	// fits, but the entire original cursor page may exceed the envelope.
	for i := int64(1); i <= 32; i++ {
		page.Items = append(page.Items, interactive.ReplayItem{Sequence: i, Event: interactive.Event{Kind: "assistant.completed", Text: strings.Repeat("<", interactive.TextLimit)}})
	}
	out, e := ProjectReplay(page, 0)
	if e != nil || !out.Valid(0) || len(out.Items) != 1 || out.Items[0].Sequence != 1 || out.LastSequence != 32 {
		t.Fatal("bounded cursor projection incorrect", e)
	}
	raw, e := json.Marshal(out)
	if e != nil || len(raw) > MaxBody {
		t.Fatal("oversized replay", e)
	}
	page.Items = page.Items[1:]
	out, e = ProjectReplay(page, 1)
	if e != nil || out.Items[0].Sequence != 2 {
		t.Fatal("next cursor lost", e)
	}
	page.Gap = true
	page.Items = nil
	out, e = ProjectReplay(page, 1)
	if e != nil || !out.Gap || len(out.Items) != 0 {
		t.Fatal("gap not preserved")
	}
	p := PendingPermissions{Items: []Permission{{ID: uuid.New(), Action: "read", State: "pending", Resources: []string{"safe/file.txt"}, ExpiresMillis: 1}}}
	if !p.Valid() {
		t.Fatal("valid pending projection rejected")
	}
	p.Items[0].Resources = []string{"../secret"}
	if p.Valid() {
		t.Fatal("unsafe resource accepted")
	}
}

func TestResumeBlockProtocolIsBounded(t *testing.T) {
	for _, v := range []struct {
		status int
		code   string
	}{{429, ResumeQueueFull}, {429, ResumeRateLimit}, {403, ResumePolicyDisabled}, {409, ResumeSizeChanged}} {
		if b := NewResumeBlock(v.status, v.code); b == nil || b.Status() != v.status || b.Code() != v.code || b.Error() == v.code {
			t.Fatal("lost bounded policy explanation")
		}
	}
	for _, v := range []struct {
		status int
		code   string
	}{{403, ResumeQueueFull}, {500, ResumeSizeChanged}, {429, "private arbitrary text"}, {200, ResumeRateLimit}} {
		if NewResumeBlock(v.status, v.code) != nil {
			t.Fatal("untrusted resume code accepted")
		}
	}
}
