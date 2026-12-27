package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"

	"github.com/nlstn/delegrove/backend/internal/auth"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func validateMode(local bool, addr string) error {
	if local {
		if os.Getenv("OIDC_ISSUER_URL") != "" || os.Getenv("PUBLIC_ORIGIN") != "" {
			return errors.New("ALLOW_LOCAL_DEV=1 cannot be combined with OIDC_ISSUER_URL or PUBLIC_ORIGIN")
		}
		if !loopbackAddress(addr) {
			return errors.New("local development requires a loopback LISTEN_ADDR")
		}
		return nil
	}
	if os.Getenv("OIDC_ISSUER_URL") == "" {
		return errors.New("configure OIDC_ISSUER_URL for OIDC mode or set ALLOW_LOCAL_DEV=1 for the loopback demo")
	}
	if env("RUNNER_MODE", "demo") != "demo" {
		return errors.New("runner execution requires local development mode")
	}
	return nil
}

func sharedHandler(ctx context.Context, db *gorm.DB) (http.Handler, func() error, error) {
	service, err := auth.New(ctx, db, auth.Config{
		Issuer:       os.Getenv("OIDC_ISSUER_URL"),
		ClientID:     os.Getenv("OIDC_CLIENT_ID"),
		ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		Origin:       os.Getenv("PUBLIC_ORIGIN"),
		AllowEmails:  os.Getenv("OIDC_ALLOWED_EMAILS"),
	})
	if err != nil {
		return nil, nil, err
	}
	frontend, err := os.OpenRoot(env("FRONTEND_DIR", "../frontend/dist"))
	if err != nil {
		return nil, nil, err
	}
	if info, err := frontend.Stat("index.html"); err != nil || !info.Mode().IsRegular() {
		_ = frontend.Close()
		return nil, nil, errors.New("build the frontend before starting OIDC mode and set FRONTEND_DIR to its dist directory")
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", service.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	// Shared task access is gated until ownership is enforced by the OData API.
	// No worker is started in this mode, including for previously queued jobs.
	unavailable := func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Task access requires session ownership support.", http.StatusServiceUnavailable)
	}
	mux.HandleFunc("/odata", unavailable)
	mux.HandleFunc("/odata/", unavailable)
	mux.Handle("GET /assets/", http.FileServerFS(frontend.FS()))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, frontend.FS(), "index.html")
	})
	log.Print("OIDC mode enabled. Task execution is available in local development.")
	return mux, frontend.Close, nil
}

func updateUser(db *gorm.DB, args []string) error {
	if len(args) != 3 || args[0] != "user" || (args[1] != "suspend" && args[1] != "restore") || args[2] == "" {
		return errors.New("usage: server user {suspend|restore} OIDC_SUBJECT")
	}
	suspend := args[1] == "suspend"
	updates := map[string]any{"suspended": suspend}
	if suspend {
		updates["session_version"] = gorm.Expr("session_version + 1")
	}
	result := db.Model(&model.User{}).Where("issuer = ? AND subject = ? AND suspended = ?",
		os.Getenv("OIDC_ISSUER_URL"), args[2], !suspend).Updates(updates)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return errors.New("account was not found or is already in the requested state")
	}
	log.Print("Account updated")
	return nil
}
