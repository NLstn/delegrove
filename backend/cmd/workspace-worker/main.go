// workspace-worker is a private disposable-preview coordinator. The public
// API still cannot submit real shared workspace assignments. Do not deploy
// this command for untrusted production sessions.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	path := flag.String("config", "", "absolute path to reviewed disposable workspace configuration")
	confirm := flag.Bool("confirm-disposable", false, "confirm this is a dedicated disposable installation")
	flag.Parse()
	if !*confirm || flag.NArg() != 0 {
		log.Fatal("explicit --config and --confirm-disposable required")
	}
	cfg, err := readConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	dsn := os.Getenv("WORKSPACE_WORKER_DATABASE_URL")
	if dsn == "" {
		log.Fatal("WORKSPACE_WORKER_DATABASE_URL is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		log.Fatal("workspace worker database connection failed")
	}
	pool, err := db.DB()
	if err != nil {
		log.Fatal("workspace worker database connection failed")
	}
	defer pool.Close()
	pool.SetMaxOpenConns(4)
	pool.SetMaxIdleConns(2)
	if err = leaseworker.CheckWorkspaceWorkerRole(ctx, db); err != nil {
		log.Fatal(err)
	}
	if err = runWorkspace(ctx, db, cfg); err != nil {
		log.Fatal(err)
	}
}
