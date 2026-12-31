package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func supportedPolicy(p broker.Policy, connection string) bool {
	foundInference, foundSource := false, false
	for _, b := range p.Bindings {
		if b.Name == connection && b.Provider == "litellm" {
			foundInference = true
		}
		if b.Provider == "github-app" {
			foundSource = true
		}
	}
	return foundInference && foundSource
}
func runControl(ctx context.Context, db *gorm.DB, c config, s startup) error {
	if !supportedPolicy(s.policy, c.InferenceConnection) || artifact.ValidateResultKeyring(s.keyring) != nil {
		return invalid
	}
	vault, e := broker.NewKV2WithRoots(c.VaultOrigin, c.VaultMount, c.VaultTokenFile, s.roots)
	if e != nil {
		return invalid
	}
	b, e := broker.NewWithRoots(db, vault, s.policy, s.roots)
	if e != nil {
		return invalid
	}
	github := artifact.NewGitHubMaterializer()
	defer github.Close()
	result, e := artifact.NewResultStore(db, s.keyring, github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	defer s.clearKeys()
	if e != nil {
		return invalid
	}
	phase, e := workspace.NewPhaseAuthority(s.phaseCA, s.phaseKey)
	if e != nil {
		return invalid
	}
	var provisioner *broker.Provisioner
	if c.RuntimeImages.RunMode == "" {
		provisioner, e = broker.NewProvisioner(b, s.workloadCA, s.workloadKey, c.InferenceConnection)
		if e != nil {
			return invalid
		}
	} else if c.RuntimeImages.RunMode != env.WorkspaceInteractiveV1 || s.runtimeKeys == nil || s.interactiveKey == nil || s.interactiveCA == nil {
		return invalid
	}
	// Live startup verification is independent from the worker process. Static
	// installation pins or a successful previous deployment cannot authorize a
	// launch. Probe, inspection and management accounts are separately checked.
	startup, cancel := context.WithTimeout(ctx, 2*time.Minute)
	mgr, storage, checkAdmission, e := preflightClients(startup, c, s)
	cancel()
	if e != nil {
		return e
	}
	verify, cancel := context.WithTimeout(ctx, 8*time.Minute)
	verified, e := verification.Verify(verify, s.verifier, os.Stdout)
	cancel()
	if e != nil || verified.Binding() != c.ExpectedBinding {
		return errors.New("live disposable control verification failed; no listener started")
	}
	inspect, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, reader, e := verified.Recheck(inspect)
	if e != nil {
		cancel()
		return errKubernetes
	}
	rc, e := reader.RuntimeClasses.Get(inspect, c.Sandbox.RuntimeClass, meta.GetOptions{})
	cancel()
	if e != nil || rc == nil {
		return errKubernetes
	}
	launch, e := verified.WorkspaceLaunchGuard(c.Sandbox, string(c.StorageTemplate.NamespaceUID), string(rc.UID))
	if e != nil {
		return errKubernetes
	}
	guard := func(ctx context.Context) error {
		if e := launch(ctx); e != nil {
			return e
		}
		if e := storage.CheckWorkspaceInstallation(ctx, c.StorageTemplate); e != nil {
			return e
		}
		if e := checkAdmission(ctx); e != nil {
			return e
		}
		return checkControlNamespace(ctx, mgr, c)
	}
	j := workspace.New(db)
	manager := workspace.CapabilityManager{Journal: j, Provider: kube.WorkspaceCapabilityProvider{Core: mgr.CoreV1(), RBAC: mgr.RbacV1(), Authorization: mgr.AuthorizationV1()}, Audience: c.APIAudience}
	steps := c.ManagementAcquisitionSteps
	if steps == 0 {
		steps = 1
	}
	authority, e := workspace.NewCapabilityControllerWithAcquisitionBatch(manager, c.ExpectedBinding, c.ControlNamespace, c.ControlNamespaceUID, guard, c.ManagementConcurrency, steps)
	if e != nil {
		return e
	}
	var catalog *env.WorkspaceTextCatalog
	if c.WorkspaceTextCatalogDir != "" {
		catalog, e = env.OpenWorkspaceTextCatalog(c.WorkspaceTextCatalogDir)
		if e != nil {
			return invalid
		}
		defer catalog.Close()
	}
	services := broker.WorkspaceControlServices{Binding: c.ExpectedBinding, ControllerCA: s.controllerCA, PhaseAuthority: phase, Journal: j, Broker: b, ResultStore: result, Capabilities: authority, WorkloadProvisioner: provisioner, TextCatalog: catalog}
	if c.RuntimeImages.RunMode == env.WorkspaceInteractiveV1 {
		var management *broker.PrivateOwnerManagement
		if c.OwnerManagement != nil {
			management = &broker.PrivateOwnerManagement{Listener: broker.PrivateListener{Address: c.OwnerManagement.Listener.Address, TLS: s.ownerManagementTLS}, ClientCA: s.ownerManagementCA, DatabaseRole: c.DatabaseRole}
		}
		factory := broker.NewPrivateInteractiveServers
		if c.RestoredInteractive {
			factory = broker.NewPrivateRestorableInteractiveServers
		}
		servers, e := factory(services, broker.PrivateInteractiveInstallation{
			Controller: broker.PrivateListener{Address: c.Controller.Address, TLS: s.controllerTLS}, Transfer: broker.PrivateListener{Address: c.Transfer.Address, TLS: s.transferTLS}, Runtime: broker.PrivateListener{Address: c.Inference.Address, TLS: s.inferenceTLS},
			PhaseCA: s.phaseCA, LegacyWorkloadCA: s.workloadCA, InteractiveCA: s.interactiveCA, InteractiveKey: s.interactiveKey, RuntimeKeys: s.runtimeKeys, ResultKeys: s.keyring, ModelConnection: c.InferenceConnection, TransferParent: c.TransferParent, OwnerManagement: management,
		})
		s.clearKeys()
		if e != nil {
			return e
		}
		return servePrivate(ctx, servers, result)
	}
	s.clearKeys()
	cserver, e := broker.NewWorkspaceControlServer(c.Controller.Address, s.controllerTLS, services)
	if e != nil {
		return e
	}
	tserver, e := broker.NewWorkspaceTransferServer(c.Transfer.Address, s.transferTLS, s.phaseCA, b, c.TransferParent, result)
	if e != nil {
		return e
	}
	iserver, e := broker.NewPrivateInferenceServer(c.Inference.Address, s.inferenceTLS, s.workloadCA, b)
	if e != nil {
		return e
	}
	// All sockets are bound before any listener serves; cancellation never
	// claims cleanup or issues replacement authority. The journal recovers it.
	return servePrivate(ctx, []*http.Server{cserver, tserver, iserver}, result)
}
func servePrivate(ctx context.Context, servers []*http.Server, results *artifact.ResultStore) error {
	if (len(servers) != 3 && len(servers) != 4) || results == nil || ctx.Err() != nil {
		return invalid
	}
	listeners := make([]net.Listener, 0, len(servers))
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for _, server := range servers {
		l, e := net.Listen("tcp", server.Addr)
		if e != nil {
			return errors.New("private listener bind failed; no service exposed")
		}
		listeners = append(listeners, l)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	done := make(chan error, len(servers))
	for i, server := range servers {
		go func(s *http.Server, l net.Listener) { done <- s.ServeTLS(l, "", "") }(server, listeners[i])
	}
	log.Print("Disposable private control, phase and inference listeners started; public task admission disabled")
	maintenance, cancel := context.WithCancel(ctx)
	maintenanceDone := make(chan struct{})
	defer func() { cancel(); <-maintenanceDone }()
	go func() {
		defer close(maintenanceDone)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-maintenance.Done():
				return
			case <-ticker.C:
				work, stop := context.WithTimeout(maintenance, 20*time.Second)
				_, e := results.PurgeExpired(work)
				stop()
				if e != nil && maintenance.Err() == nil {
					log.Print("Private artifact expiry maintenance failed")
				}
			}
		}
	}()
	var result error
	remaining := len(servers)
	select {
	case <-ctx.Done():
	case <-done:
		remaining--
		result = errors.New("private service stopped unexpectedly")
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	// Stop accepting new operations on all listeners concurrently.
	stopped := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			e := s.Shutdown(shutdown)
			if e != nil {
				_ = s.Close()
			}
			stopped <- e
		}(s)
	}
	for range servers {
		if e := <-stopped; e != nil && result == nil {
			result = errors.New("private service shutdown interrupted; durable recovery required")
		}
	}
	for range remaining {
		if e := <-done; !errors.Is(e, http.ErrServerClosed) && result == nil {
			result = errors.New("private service stopped unexpectedly")
		}
	}
	return result
}
