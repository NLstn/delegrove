package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/worker"
	odatasqlite "github.com/nlstn/go-odata/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func main() {
	if os.Getenv("ALLOW_LOCAL_DEV") != "1" {
		log.Fatal("Set ALLOW_LOCAL_DEV=1 for this single-user, unauthenticated development scaffold. Never expose it publicly.")
	}
	var db *gorm.DB
	var err error
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	} else {
		db, err = gorm.Open(sqlite.Open(env("SQLITE_PATH", "delegrove.db")), &gorm.Config{})
		if err == nil {
			err = odatasqlite.Configure(db)
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	if err = model.Migrate(db); err != nil {
		log.Fatal(err)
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		worker.Worker{DB: db, Runner: engine, Timeout: 30 * time.Minute}.Run(ctx)
	}()
	server := &http.Server{Addr: env("LISTEN_ADDR", "127.0.0.1:8080"), Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("LOCAL DEVELOPMENT ONLY: %s (%s runner)", server.Addr, engine.Mode())
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	stop()
	<-workerDone
}
