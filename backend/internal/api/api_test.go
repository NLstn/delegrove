package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/worker"
	odatasqlite "github.com/nlstn/go-odata/sqlite"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSessionLifecycle(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err = odatasqlite.Configure(db); err != nil {
		t.Fatal(err)
	}
	if err = model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	if err = model.Seed(db, "Default", "test/model"); err != nil {
		t.Fatal(err)
	}
	var p model.Profile
	if err = db.First(&p).Error; err != nil {
		t.Fatal(err)
	}
	handler, err := api.New(db, "demo")
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, body any, expect int) *httptest.ResponseRecorder {
		t.Helper()
		var b bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&b).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &b)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != expect {
			t.Fatalf("%s %s => %d (want %d): %s", method, path, rec.Code, expect, rec.Body.String())
		}
		return rec
	}
	metadata := request("GET", "/odata/$metadata", nil, 200)
	if strings.Contains(metadata.Body.String(), "PublicationApproval") || strings.Contains(metadata.Body.String(), "PublicationOperation") || strings.Contains(metadata.Body.String(), "PublicationPlanPin") || strings.Contains(metadata.Body.String(), "PublicationStepIntent") || strings.Contains(metadata.Body.String(), "PublicationStepReceipt") {
		t.Fatal("private publication authority exposed through metadata")
	}
	request("GET", "/odata/PublicationApprovals", nil, 405)
	request("GET", "/odata/PublicationOperations", nil, 405)
	request("GET", "/odata/PublicationPlanPins", nil, 405)
	request("GET", "/odata/PublicationStepIntents", nil, 405)
	request("GET", "/odata/PublicationStepReceipts", nil, 405)
	request("GET", "/odata/Profiles", nil, 200)
	request("POST", "/odata/Sessions", map[string]string{}, 400)
	request("POST", "/odata/$batch", map[string]string{}, 405)
	request("POST", "/odata/Sessions", map[string]string{"Title": "test", "Repository": "file:///etc", "Prompt": "test", "ProfileID": p.ID.String()}, 400)
	payload := map[string]string{"Title": "test", "Repository": "https://github.com/NLstn/go-odata", "Prompt": "test", "ProfileID": p.ID.String()}
	invalid := map[string]any{"Title": "test", "Repository": "https://github.com/NLstn/go-odata", "Prompt": "test", "ProfileID": p.ID.String(), "Status": "succeeded"}
	request("POST", "/odata/Sessions", invalid, 400)
	delete(invalid, "Status")
	invalid["Events"] = []any{}
	request("POST", "/odata/Sessions", invalid, 400)
	delete(invalid, "Events")
	invalid["ProfileID"] = model.ID().String()
	request("POST", "/odata/Sessions", invalid, 400)
	var count int64
	db.Model(&model.Session{}).Count(&count)
	if count != 0 {
		t.Fatalf("invalid create persisted %d sessions", count)
	}

	// Inject a failed event write to verify the whole creation is atomic.
	if err := db.Callback().Create().Before("gorm:create").Register("test:fail-event", func(tx *gorm.DB) {
		if tx.Statement.Table == "session_events" {
			tx.AddError(errors.New("test event failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	request("POST", "/odata/Sessions", payload, 500)
	if err := db.Callback().Create().Remove("test:fail-event"); err != nil {
		t.Fatal(err)
	}
	for _, entity := range []any{&model.Session{}, &model.Execution{}, &model.SessionEvent{}} {
		if err := db.Model(entity).Count(&count).Error; err != nil || count != 0 {
			t.Fatalf("rollback failed: %T count=%d err=%v", entity, count, err)
		}
	}
	start := request("POST", "/odata/Sessions", payload, 201)
	var session model.Session
	if err := json.Unmarshal(start.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	if session.Status != model.Queued || session.ID.Version() != 7 || session.Model != "test/model" || session.ProfileVersion != 1 || session.RunnerMode != "demo" {
		t.Fatalf("expected queued, got %+v", session)
	}
	request("GET", "/odata/Sessions?$filter=Status%20eq%20%27queued%27", nil, 200)
	request("GET", "/odata/SessionEvents?$filter=SessionID%20eq%20"+session.ID.String(), nil, 200)
	path := "/odata/Sessions(" + session.ID.String() + ")"
	request("GET", path+"/Profile", nil, 200)
	request("GET", path+"/Executions", nil, 200)
	request("GET", path+"/Events", nil, 200)
	expanded := request("GET", path+"?$expand=Profile,Executions,Events", nil, 200)
	var data struct {
		Profile    model.Profile
		Executions []model.Execution
		Events     []model.SessionEvent
	}
	if err := json.Unmarshal(expanded.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if data.Profile.ID != p.ID || len(data.Executions) != 1 || len(data.Events) != 1 || data.Events[0].ExecutionID != data.Executions[0].ID {
		t.Fatalf("invalid expanded relations: %s", expanded.Body.String())
	}
	request("PATCH", path, map[string]string{"Title": "Renamed"}, 204)
	current := request("GET", path, nil, 200)
	if !strings.Contains(current.Body.String(), "Renamed") {
		t.Fatalf("rename not persisted: %s", current.Body.String())
	}
	request("PATCH", path, map[string]string{"Status": "succeeded"}, 400)
	request("PATCH", path, map[string]string{"Title": "  "}, 400)
	request("PATCH", path, map[string]string{"ProfileID": p.ID.String()}, 400)
	request("POST", path+"/Executions", map[string]string{}, 405)
	request("POST", path+"/Delegrove.Cancel", map[string]string{}, 204)
	request("POST", path+"/Delegrove.Cancel", map[string]string{}, 409)
	start = request("POST", "/odata/Sessions", payload, 201)
	if err := json.Unmarshal(start.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.Worker{DB: db, Runner: runner.Demo{}, Timeout: 10 * time.Second}.Run(ctx)
	}()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(8 * time.Second)
	for {
		var s model.Session
		if err := db.First(&s, "id = ?", session.ID).Error; err != nil {
			t.Fatal(err)
		}
		if s.Status == model.Succeeded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("execution did not succeed: %s", s.Status)
		}
		time.Sleep(100 * time.Millisecond)
	}
	request(http.MethodGet, "/odata/Executions?$filter=Status%20eq%20%27succeeded%27", nil, 200)
}
