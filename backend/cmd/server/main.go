package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/auth"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/worker"
	odatasqlite "github.com/nlstn/go-odata/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func main() {
	local := os.Getenv("ALLOW_LOCAL_DEV") == "1"
	if len(os.Args) == 2 && os.Args[1] == "migrate" {
		if err := migrateCommand(os.Getenv); err != nil {
			log.Fatal(err)
		}
		log.Print("Managed schema migration committed")
		return
	}
	addr := env("LISTEN_ADDR", "127.0.0.1:8080")
	if err := validateManagedSchemaMode(local, os.Getenv); err != nil {
		log.Fatal(err)
	}
	if err := validateMode(local, addr); err != nil {
		log.Fatal(err)
	}
	desktop, err := configuredDesktopQualification(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	var db *gorm.DB
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	} else {
		db, err = gorm.Open(sqlite.Open(env("SQLITE_PATH", "delegrove.db")), &gorm.Config{})
		if err == nil {
			err = odatasqlite.Configure(db)
		}
	}
	if err != nil {
		log.Fatal("database open failed")
	}
	if os.Getenv("SCHEMA_MANAGED_EXTERNALLY") == "1" {
		err = model.CheckManagedManagementRole(db)
	} else {
		err = model.Migrate(db)
	}
	if err != nil {
		log.Fatal("database schema setup failed; check the configured migration mode and database")
	}
	if len(os.Args) > 1 {
		if local {
			log.Fatal("Administration commands require OIDC mode")
		}
		command := updateUser
		if os.Args[1] == "environment" {
			command = updateEnvironment
		}
		if err := command(db, os.Args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !local {
		handler, closeFrontend, err := sharedHandler(ctx, db, desktop)
		if err != nil {
			log.Fatal(err)
		}
		if desktop != nil {
			err = serveDesktopQualification(ctx, addr, handler, desktop)
		} else {
			err = serve(ctx, addr, handler)
		}
		// Cancel the native lifecycle on any server exit; wait for its
		// hijacked sockets before closing the signed management client.
		stop()
		closeErr := closeFrontend()
		if err != nil {
			log.Fatal(err)
		}
		if closeErr != nil {
			log.Fatal(closeErr)
		}
		return
	}

	var engine runner.Runner = runner.Demo{}
	switch env("RUNNER_MODE", "demo") {
	case "demo":
	case "docker":
		if os.Getenv("OPENAI_API_KEY") == "" {
			log.Fatal("Docker mode requires an explicitly supplied development OPENAI_API_KEY")
		}
		engine = runner.Docker{Image: env("RUNNER_IMAGE", "delegrove-runner:dev")}
	default:
		log.Fatal("Unknown RUNNER_MODE")
	}
	if err = model.Seed(db, "Default profile", env("AGENT_MODEL", "openai/gpt-4.1-mini")); err != nil {
		log.Fatal(err)
	}
	handler, err := api.New(db, engine.Mode())
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/session", auth.DevelopmentStatus)
	mux.Handle("/", handler)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		worker.Worker{DB: db, Runner: engine, Timeout: 30 * time.Minute}.Run(ctx)
	}()
	log.Printf("Local development on %s (%s runner)", addr, engine.Mode())
	err = serve(ctx, addr, mux)
	stop()
	<-workerDone
	if err != nil {
		log.Fatal(err)
	}
}

func serve(ctx context.Context, addr string, handler http.Handler) error {
	server := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func loopbackAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
}
