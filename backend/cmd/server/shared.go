package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/user"
	"time"

	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/auth"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// A shared API never accepts an adapter or installation from a browser.
// The operator must explicitly opt in to a fixed synthetic probe partition;
// the ordinary server is still demo-only unless configured this way.
func sharedAssignment(get func(string) string) (string, string, error) {
	adapter, binding := get("SHARED_EXECUTION_ADAPTER"), get("SHARED_EXECUTION_BINDING")
	if adapter == "" {
		adapter = model.DemoAdapter
	}
	if adapter == model.KubernetesOpenCodeAdapter || !model.ValidSharedAssignment(adapter, binding) || (adapter == model.KubernetesProbeAdapter && get("SHARED_CONFIRM_SYNTHETIC_PROBE") != "1") {
		return "", "", errors.New("invalid shared execution assignment; Kubernetes probe requires explicit synthetic-only confirmation and verified installation binding")
	}
	return adapter, binding, nil
}
func validateMode(local bool, addr string) error {
	if local {
		if brokerConfigured(os.Getenv) || inferenceConfigured(os.Getenv) || os.Getenv(resultKeyringEnv) != "" || managementConfigured(os.Getenv) || publicationConfigured(os.Getenv) {
			return errors.New("connection broker, retained artifacts and owner management require OIDC mode")
		}
		if os.Getenv("SHARED_EXECUTION_ADAPTER") != "" || os.Getenv("SHARED_EXECUTION_BINDING") != "" {
			return errors.New("shared adapter configuration cannot be combined with local development")
		}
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
		return errors.New("real runner execution requires local development mode")
	}
	_, _, err := sharedAssignment(os.Getenv)
	return err
}

func sharedHandler(ctx context.Context, db *gorm.DB, desktop *desktopQualification) (http.Handler, func() error, error) {
	service, err := auth.New(ctx, db, auth.Config{
		Issuer:        os.Getenv("OIDC_ISSUER_URL"),
		ClientID:      os.Getenv("OIDC_CLIENT_ID"),
		ClientSecret:  os.Getenv("OIDC_CLIENT_SECRET"),
		Origin:        os.Getenv("PUBLIC_ORIGIN"),
		AllowEmails:   os.Getenv("OIDC_ALLOWED_EMAILS"),
		GroupMappings: os.Getenv("OIDC_TEAM_GROUP_MAPPINGS"),
	})
	if err != nil {
		return nil, nil, err
	}
	connections, err := configuredBroker(ctx, db, os.Getenv)
	if err != nil {
		return nil, nil, err
	}
	var resolver artifact.RepositoryCredentials
	if connections != nil {
		resolver = connections.GitHubCredentials()
	}
	result, closeResult, err := configuredArtifactReader(db, resolver, os.Getenv)
	if err != nil {
		return nil, nil, err
	}
	ownerManagement, managementBinding, err := configuredOwnerManagement(os.Getenv)
	if err != nil {
		closeResult()
		return nil, nil, err
	}
	closeManagement := func() {
		if ownerManagement != nil {
			ownerManagement.Close()
		}
	}

	ownerPublication, err := configuredOwnerPublication(os.Getenv)
	if err != nil || (ownerPublication != nil && result == nil) {
		if ownerPublication != nil {
			ownerPublication.Close()
		}
		closeManagement()
		closeResult()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, publicationInvalid
	}
	var drainDesktop func(context.Context) error
	initialized := false
	defer func() {
		if !initialized {
			if drainDesktop != nil {
				drain, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				_ = drainDesktop(drain)
				cancel()
			}
			ownerPublication.Close()
			closeManagement()
			closeResult()
		}
	}()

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
	mux.Handle("/access/", service.AccessHandler())
	mux.Handle("/environments/", service.EnvironmentHandler())
	mux.Handle("/connections/", service.ConnectionHandler(connections))
	artifactHandler := service.ArtifactHandler(result)
	mux.Handle("/artifacts/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ownerPublication != nil {
			w.Header().Set("X-Delegrove-Publication", "draft")
		}
		// Limit the authentication plus live provider recheck within the
		// ordinary API server's write deadline. Only a successful patch
		// response may extend its own bounded write deadline.
		work, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		artifactHandler.ServeHTTP(w, r.WithContext(work))
	}))
	if ownerPublication != nil {
		publicationHandler := service.PublicationHandler(ownerPublication.approver, ownerPublication.status)
		mux.Handle("GET /artifacts/{execution}/publication", publicationHandler)
		mux.Handle("POST /artifacts/{execution}/publication/approve", publicationHandler)
		mux.Handle("GET /artifacts/{execution}/publication/status", publicationHandler)
		mux.Handle("GET /artifacts/{execution}/publication/inspect", publicationHandler)
	}
	if desktop != nil {
		if ownerManagement == nil {
			_ = frontend.Close()
			return nil, nil, desktopQualificationInvalid
		}
		managementHandler, nativeHandler, drain, e := service.DesktopQualificationHandlers(ctx, managementBinding, ownerManagement, os.Getenv(managementRestorableEnv) == "1")
		if e != nil {
			_ = frontend.Close()
			return nil, nil, e
		}
		drainDesktop = drain
		mux.Handle("/interactive/", managementHandler)
		mux.Handle("/desktop/", nativeHandler)
	} else if ownerManagement != nil {
		factory := service.InteractiveOwnerHandler
		if os.Getenv(managementRestorableEnv) == "1" {
			factory = service.RestorableInteractiveOwnerHandler
		}
		managementHandler, e := factory(managementBinding, ownerManagement)
		if e != nil {
			_ = frontend.Close()
			return nil, nil, e
		}
		mux.Handle("/interactive/", managementHandler)
	}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("GET /readyz", readinessHandler(db, os.Getenv("SCHEMA_MANAGED_EXTERNALLY") == "1"))
	// Shared execution remains synthetic; the operator may explicitly select a verified probe partition.
	if err := model.SeedShared(db, "Shared default profile", env("AGENT_MODEL", "openai/gpt-4.1-mini")); err != nil {
		_ = frontend.Close()
		return nil, nil, err
	}
	adapter, binding, err := sharedAssignment(os.Getenv)
	if err != nil {
		_ = frontend.Close()
		return nil, nil, err
	}
	tasks, err := api.NewSharedWithAdapter(db, adapter, binding)
	if err != nil {
		_ = frontend.Close()
		return nil, nil, err
	}
	mux.Handle("/odata/", service.Tasks(tasks))
	mux.Handle("/odata", service.Tasks(tasks))
	mux.Handle("GET /assets/", http.FileServerFS(frontend.FS()))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, frontend.FS(), "index.html")
	})
	if err = startInference(ctx, connections, os.Getenv); err != nil {
		_ = frontend.Close()
		return nil, nil, err
	}
	log.Printf("OIDC mode enabled. Shared execution adapter: %s (synthetic only).", adapter)
	initialized = true
	return mux, func() error {
		var drainErr error
		if drainDesktop != nil {
			drain, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			drainErr = drainDesktop(drain)
			cancel()
		}
		ownerPublication.Close()
		closeManagement()
		closeResult()
		return errors.Join(drainErr, frontend.Close())
	}, nil
}

func updateUser(db *gorm.DB, args []string) error {
	if len(args) != 3 || args[0] != "user" || args[2] == "" {
		return errors.New("usage: server user {bootstrap-admin|suspend|restore} OIDC_SUBJECT")
	}
	operator, err := user.Current()
	if err != nil {
		return err
	}
	store := access.New(db)
	ctx := context.Background()
	issuer, subject := os.Getenv("OIDC_ISSUER_URL"), args[2]
	switch args[1] {
	case "bootstrap-admin":
		err = store.Bootstrap(ctx, operator.Username, issuer, subject)
	case "suspend", "restore":
		err = store.SetSuspended(ctx, operator.Username, issuer, subject, args[1] == "suspend")
	default:
		return errors.New("usage: server user {bootstrap-admin|suspend|restore} OIDC_SUBJECT")
	}
	if err != nil {
		return err
	}
	log.Print("Account updated")
	return nil
}

// Liveness only says the HTTP process is alive. Readiness independently checks
// PostgreSQL connectivity and, in managed mode, the committed schema revision.
// Return status only (no driver error, credential, or server metadata).
func readinessHandler(db *gorm.DB, managed bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probe, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		pool, e := db.DB()
		if e != nil || pool.PingContext(probe) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if managed && model.RequireManagedSchema(db.WithContext(probe)) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
