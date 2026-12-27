package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/google/uuid"
	odata "github.com/nlstn/go-odata"
	"gorm.io/gorm"
)

func New(db *gorm.DB, mode string) (http.Handler, error) {
	service, err := odata.NewServiceWithConfig(db, odata.ServiceConfig{MaxPageSize: 100, RequestTimeout: 15 * time.Second, MaxExpandDepth: 2})
	if err != nil {
		return nil, err
	}
	if err = service.SetBasePath("/odata"); err != nil {
		return nil, err
	}
	if err = service.SetNamespace("Delegrove"); err != nil {
		return nil, err
	}
	for _, entity := range []any{&model.Profile{}, &model.Session{}, &model.Execution{}, &model.SessionEvent{}} {
		if err := service.RegisterEntity(entity); err != nil {
			return nil, err
		}
	}
	str := reflect.TypeOf("")
	param := func(name string) odata.ParameterDefinition {
		return odata.ParameterDefinition{Name: name, Type: str, Required: true}
	}
	start := odata.ActionDefinition{Name: "StartSession", Parameters: []odata.ParameterDefinition{param("Title"), param("Repository"), param("Prompt"), param("ProfileID")}, ReturnType: reflect.TypeOf(model.Session{}), Handler: func(w http.ResponseWriter, r *http.Request, _ any, p map[string]any) error {
		title, _ := p["Title"].(string)
		repo, _ := p["Repository"].(string)
		prompt, _ := p["Prompt"].(string)
		profileID, _ := p["ProfileID"].(string)
		title = strings.TrimSpace(title)
		prompt = strings.TrimSpace(prompt)
		id, err := uuid.Parse(profileID)
		if err != nil || title == "" || len(title) > 200 || prompt == "" || len(prompt) > 16000 || !runner.ValidateRepository(repo) {
			problem(w, 400, "InvalidInput", "Provide title, prompt, profile ID and an HTTPS GitHub repository.")
			return nil
		}
		var profile model.Profile
		if err := db.WithContext(r.Context()).First(&profile, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				problem(w, 404, "NotFound", "Profile not found.")
				return nil
			}
			return err
		}
		s := model.Session{ID: model.ID(), ProfileID: id, ProfileVersion: profile.Version, Title: title, Repository: repo, Prompt: prompt, Model: profile.Model, Status: model.Queued, RunnerMode: mode}
		e := model.Execution{ID: model.ID(), SessionID: s.ID, Status: model.Queued}
		if err := db.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&s).Error; err != nil {
				return err
			}
			if err := tx.Create(&e).Error; err != nil {
				return err
			}
			return model.Event(tx, s.ID, e.ID, "status", "Session queued")
		}); err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		return json.NewEncoder(w).Encode(s)
	}}
	cancel := odata.ActionDefinition{Name: "CancelSession", Parameters: []odata.ParameterDefinition{param("SessionID")}, Handler: func(w http.ResponseWriter, r *http.Request, _ any, p map[string]any) error {
		raw, _ := p["SessionID"].(string)
		id, err := uuid.Parse(raw)
		if err != nil {
			problem(w, 400, "InvalidInput", "Invalid session ID.")
			return nil
		}
		err = db.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
			var s model.Session
			if err := tx.First(&s, "id = ?", id).Error; err != nil {
				return err
			}
			if s.Status != model.Running && s.Status != model.Queued {
				return errConflict
			}
			next := model.CancelRequested
			if s.Status == model.Queued {
				next = model.Cancelled
			}
			result := tx.Model(&s).Where("status = ?", s.Status).Update("status", next)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return errConflict
			}
			var e model.Execution
			if err := tx.Where("session_id = ?", id).Order("created_at desc").First(&e).Error; err != nil {
				return err
			}
			if next == model.Cancelled {
				if err := tx.Model(&e).Updates(map[string]any{"status": next, "finished_at": time.Now()}).Error; err != nil {
					return err
				}
			}
			return model.Event(tx, id, e.ID, "status", "Cancellation requested")
		})
		if errors.Is(err, gorm.ErrRecordNotFound) {
			problem(w, 404, "NotFound", "Session not found.")
			return nil
		}
		if errors.Is(err, errConflict) {
			problem(w, 409, "Conflict", "Session cannot be cancelled in its current state.")
			return nil
		}
		if err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}}
	for _, action := range []odata.ActionDefinition{start, cancel} {
		if err := service.RegisterAction(action); err != nil {
			return nil, err
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "runnerMode": mode})
	})
	mux.Handle("/odata/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Single-user local development only. No batch or general writes: mutations use actions.
		if strings.Contains(r.URL.Path, "$batch") || (r.Method != http.MethodGet && r.Method != http.MethodHead && !(r.Method == http.MethodPost && (r.URL.Path == "/odata/StartSession" || r.URL.Path == "/odata/CancelSession"))) {
			problem(w, 405, "MethodNotAllowed", "Use an explicit OData action.")
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
		}
		service.ServeHTTP(w, r)
	}))
	return mux, nil
}

var errConflict = errors.New("state conflict")

func problem(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}
