// The shared preview worker is separately provisioned and authenticates to
// PostgreSQL using its own database role. It can execute only the simulation.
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
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	dsn := os.Getenv("WORKER_DATABASE_URL")
	if dsn == "" {
		log.Fatal("WORKER_DATABASE_URL is required")
	}
	if mode := os.Getenv("RUNNER_MODE"); mode != "" && mode != "demo" {
		log.Fatal("shared worker supports only the deterministic demo")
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
	if !db.Migrator().HasTable("worker_leases") {
		log.Fatal("run the API schema migration before starting the worker")
	}
	store, err := leaseworker.NewStore(db, uuid.New(), 15*time.Second, 30*time.Minute)
	if err != nil {
		log.Fatal("invalid worker configuration")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Print("Shared simulation worker started; no source or model provider will be contacted")
	(leaseworker.Worker{Store: store}).Run(ctx)
}
