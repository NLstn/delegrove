package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	request("GET", "/odata/$metadata", nil, 200)
	request("GET", "/odata/Profiles", nil, 200)
	request("POST", "/odata/Sessions", map[string]string{}, 405)
	request("POST", "/odata/$batch", map[string]string{}, 405)
	request("POST", "/odata/StartSession", map[string]string{"Title": "test", "Repository": "file:///etc", "Prompt": "test", "ProfileID": p.ID.String()}, 400)
	payload := map[string]string{"Title": "test", "Repository": "https://github.com/NLstn/go-odata", "Prompt": "test", "ProfileID": p.ID.String()}
	start := request("POST", "/odata/StartSession", payload, 200)
	var session model.Session
	if err := json.Unmarshal(start.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	if session.Status != model.Queued {
		t.Fatalf("expected queued, got %+v", session)
	}
	request("GET", "/odata/Sessions?$filter=Status%20eq%20%27queued%27", nil, 200)
	request("GET", "/odata/SessionEvents?$filter=SessionID%20eq%20"+session.ID.String(), nil, 200)
	request("POST", "/odata/CancelSession", map[string]string{"SessionID": session.ID.String()}, 204)
	request("POST", "/odata/CancelSession", map[string]string{"SessionID": session.ID.String()}, 409)
	start = request("POST", "/odata/StartSession", payload, 200)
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
