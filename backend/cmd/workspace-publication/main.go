// workspace-publication is the separate, explicitly enabled disposable
// private publication actor. It never mounts a browser or workload API,
// runs untrusted code, or receives a generic provider request.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	path := flag.String("config", "", "absolute path to reviewed private publication configuration")
	confirm := flag.Bool("confirm-disposable", false, "confirm isolated disposable publication actor")
	check := flag.Bool("check-config", false, "validate configuration and local runtime without network I/O")
	podIP := flag.String("listen-pod-ip", "", "trusted private Pod IP for an explicit Service-origin configuration")
	expectedRole := flag.String("expected-role", "", "require the exact independently provisioned actor role")
	expectedOrigin := flag.String("expected-origin", "", "require the reviewed private Service origin")
	flag.Parse()
	if !*confirm || flag.NArg() != 0 || os.Getenv("ALLOW_LOCAL_DEV") == "1" {
		log.Fatal("explicit --config and --confirm-disposable required")
	}
	c, e := readPodConfig(*path, *podIP)
	if e != nil || (*expectedRole != "" && string(c.Role) != *expectedRole) || (*expectedOrigin != "" && c.Origin != *expectedOrigin) {
		log.Fatal(invalid)
	}
	s, e := c.load()
	if e != nil {
		log.Fatal(invalid)
	}
	defer s.clearKeys()
	if artifact.CheckPatchRuntime(context.Background()) != nil {
		log.Fatal("private publication requires Git and isolated writable patch scratch")
	}
	if *check {
		log.Print("Private disposable publication configuration verified; no listener or provider started")
		return
	}
	dsn := os.Getenv("WORKSPACE_PUBLICATION_DATABASE_URL")
	if dsn == "" {
		log.Fatal("explicit WORKSPACE_PUBLICATION_DATABASE_URL required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		log.Fatal("publication database connection failed")
	}
	pool, e := db.DB()
	if e != nil {
		log.Fatal("publication database connection failed")
	}
	defer pool.Close()
	pool.SetMaxOpenConns(12)
	pool.SetMaxIdleConns(4)
	if e = model.CheckPublicationRole(db.WithContext(ctx), c.Role, c.DatabaseRole); e != nil {
		log.Fatal("dedicated exact publication database role required")
	}
	if e = run(ctx, db, c, s); e != nil {
		log.Fatal("private publication service failed")
	}
}
func run(ctx context.Context, db *gorm.DB, c config, s startup) error {
	vault, e := broker.NewKV2WithRoots(c.VaultOrigin, c.VaultMount, c.VaultTokenFile, s.vaultRoots)
	if e != nil {
		return invalid
	}
	b, e := broker.New(db, vault, s.policy)
	if e != nil {
		return invalid
	}
	github, makeProcessor, e := providerFactories(c)
	if e != nil {
		return invalid
	}
	defer github.Close()
	result, e := artifact.NewResultStore(db, s.keys, github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	if e != nil {
		return invalid
	}
	store, e := artifact.NewManagedPublicationStore(result, github, b.GitHubPublicationCredentials(), c.Role, c.DatabaseRole)
	if e != nil {
		return invalid
	}
	h, e := artifact.NewPrivatePublicationOwnerHandler(store, s.verifier)
	if e != nil {
		return invalid
	}
	// The listener is exact private numeric TLS, with dedicated client CA.
	// Limit concurrent calls and never log prompts, provider responses, URLs,
	// credentials, login IDs, or owner data.
	gate := make(chan struct{}, 4)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "private, no-store")
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"code":"unavailable"}`))
			return
		}
		h.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler, TLSConfig: s.serverTLS, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(os.Stderr, "private publication listener: ", log.LstdFlags)}
	// Call TLS only, after role and config checks. A failed bind cannot
	// start the trusted worker or issue a provider credential.
	listener, e := net.Listen("tcp", c.Address)
	if e != nil {
		return invalid
	}
	defer listener.Close()
	var processor *artifact.PublicationProcessor
	var worker *artifact.PublicationWorker
	if c.Role == model.PublicationPublisher {
		processor, e = makeProcessor(store, s.appKeys)
		if e != nil {
			return invalid
		}
		defer processor.Close()
		worker, e = artifact.NewPublicationWorker(processor)
		if e != nil {
			return invalid
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	workerDone := make(chan struct{})
	if worker == nil {
		close(workerDone)
	} else {
		go func() {
			defer close(workerDone)
			for {
				if runCtx.Err() != nil {
					return
				}
				_, e := worker.RunOne(runCtx)
				if e != nil && runCtx.Err() == nil {
					log.Print("Private publication attempt deferred or not confirmed")
				}
				t := time.NewTimer(5 * time.Second)
				select {
				case <-runCtx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
		}()
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeTLS(listener, "", "") }()
	log.Print("Disposable private publication actor started; browser routes remain separately configured")
	var err error
	select {
	case <-ctx.Done():
	case err = <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	_ = srv.Shutdown(shutdown)
	_ = srv.Close()
	select {
	case <-workerDone:
	case <-shutdown.Done():
	}
	return err
}
