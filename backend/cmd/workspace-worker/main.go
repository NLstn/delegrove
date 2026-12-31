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
	"github.com/nlstn/delegrove/backend/internal/pilotpackage"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	path := flag.String("config", "", "absolute path to reviewed disposable workspace configuration")
	confirm := flag.Bool("confirm-disposable", false, "confirm this is a dedicated disposable installation")
	check := flag.Bool("check-config", false, "validate explicit worker files and controller identity without database or external I/O")
	prepare := flag.Bool("prepare-package", false, "stage a disposable Helm input projection")
	checkReady := flag.Bool("check-package-ready", false, "check current private worker preflight marker without network I/O")
	packageReady := flag.Bool("package-ready", false, "write a private readiness marker after live worker preflight")
	flag.Parse()
	if !*confirm || flag.NArg() != 0 || os.Getenv("ALLOW_LOCAL_DEV") == "1" {
		log.Fatal("explicit --config and --confirm-disposable required; local development is not supported")
	}
	if *checkReady {
		if *prepare || *path != "" || *check || *packageReady || checkPackageReady(pilotpackage.ReadyFile, "/proc/1/stat") != nil {
			os.Exit(1)
		}
		return
	}
	if *prepare {
		if *path != "" || *check || *packageReady {
			log.Fatal(errConfig)
		}
		if e := preparePackage(pilotpackage.Input, pilotpackage.Parent, pilotpackage.Observations, os.Getenv("DELEGROVE_CONTROLLER_ORIGIN"), os.Getenv("DELEGROVE_GATEWAY_NAMESPACE"), os.Getenv("DELEGROVE_VERIFICATION_ENDPOINTS"), os.Getenv("DELEGROVE_WORKSPACE_RUN_MODE"), os.Getenv("DELEGROVE_WORKSPACE_RESTORABLE"), os.Getenv("DELEGROVE_WORKER_HOLDER_ID")); e != nil {
			log.Fatal(errConfig)
		}
		log.Print("Private disposable package files staged; live preflight still required")
		return
	}
	if *packageReady {
		if *path != pilotpackage.Config || *check || clearPackageReady() != nil {
			log.Fatal(errConfig)
		}
		defer clearPackageReady()
	}
	cfg, err := readConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		// Same local startup constructors as the live worker; no database,
		// Kubernetes request, provider call or claim is attempted.
		if _, _, _, err = cfg.loadStartup(); err != nil {
			log.Fatal(errConfig)
		}
		log.Print("Disposable worker files and controller identity validated; no live installation or database verified")
		return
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
	if err = runWorkspace(ctx, db, cfg, *packageReady); err != nil {
		log.Fatal(err)
	}
}
