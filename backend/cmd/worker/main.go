// The shared preview worker is separately provisioned and authenticates to
// PostgreSQL using its own database role. It can execute only the local
// demo or an explicitly verified disposable fixed synthetic sandbox probe.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	dsn := os.Getenv("WORKER_DATABASE_URL")
	if dsn == "" {
		log.Fatal("WORKER_DATABASE_URL is required")
	}
	mode := os.Getenv("RUNNER_MODE")
	if mode == "" {
		mode = model.DemoAdapter
	}
	if mode != model.DemoAdapter && mode != model.KubernetesProbeAdapter {
		log.Fatal("shared worker supports only deterministic synthetic execution")
	}
	if mode == model.KubernetesProbeAdapter {
		if _, err := probeConfiguration(os.Getenv); err != nil {
			log.Fatal(err)
		}
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		log.Fatal("worker database connection failed")
	}
	pool, err := db.DB()
	if err != nil {
		log.Fatal("worker database connection failed")
	}
	defer pool.Close()
	pool.SetMaxOpenConns(4)
	pool.SetMaxIdleConns(2)
	if err := model.RequireNotQuarantined(db); err != nil {
		log.Fatal(err)
	}
	if managed := os.Getenv("WORKER_MANAGED_DEPLOYMENT"); managed != "" && managed != "0" {
		if managed != "1" || mode != model.DemoAdapter || leaseworker.CheckPreviewWorkerRole(db) != nil {
			log.Fatal("managed preview requires a dedicated restricted synthetic PostgreSQL role")
		}
	}
	if !db.Migrator().HasTable("worker_leases") {
		log.Fatal("run the API schema migration before starting the worker")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if mode == model.KubernetesProbeAdapter {
		if err := runProbeWorker(ctx, db, os.Getenv, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	store, err := leaseworker.NewStore(db, uuid.New(), 15*time.Second, 30*time.Minute)
	if err != nil {
		log.Fatal("invalid worker configuration")
	}
	log.Print("Shared simulation worker started; no source or model provider will be contacted")
	(leaseworker.Worker{Store: store}).Run(ctx)
}
