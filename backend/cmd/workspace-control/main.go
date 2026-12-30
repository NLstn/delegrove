// workspace-control runs only an explicitly reviewed disposable private
// control-plane installation. It never mounts a browser/OData dispatcher,
// admits a shared session or creates a general-purpose admin endpoint.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/google/uuid"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/pilotpackage"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	rbac "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func main() {
	path := flag.String("config", "", "absolute path to reviewed disposable control configuration")
	confirm := flag.Bool("confirm-disposable", false, "confirm dedicated disposable installation")
	render := flag.Bool("render-roles", false, "render non-secret reviewed static Kubernetes RBAC, never apply it")
	renderAdmission := flag.Bool("render-admission", false, "render non-secret dedicated runner admission policies, never apply them")
	renderStorage := flag.Bool("render-storage-roles", false, "render reviewed static provisioner RBAC for a separate trusted identity, never apply it")
	storageNamespace := flag.String("storage-namespace", "", "explicit trusted static storage identity namespace")
	storageAccount := flag.String("storage-account", "", "explicit trusted static storage service account")
	check := flag.Bool("check-config", false, "validate explicit files and configuration without external I/O")
	prepare := flag.Bool("prepare-package", false, "stage a disposable Helm input projection into the private runtime volume")
	flag.Parse()
	modes := 0
	for _, mode := range []bool{*render, *renderAdmission, *renderStorage, *check, *prepare} {
		if mode {
			modes++
		}
	}
	if !*confirm || flag.NArg() != 0 || modes > 1 ||
		(*renderStorage && (*storageNamespace == "" || *storageAccount == "")) ||
		(!*renderStorage && (*storageNamespace != "" || *storageAccount != "")) {
		log.Fatal("explicit --config and --confirm-disposable required")
	}
	if *prepare {
		if *path != "" || os.Getenv("ALLOW_LOCAL_DEV") == "1" {
			log.Fatal(invalid)
		}
		catalog := ""
		if _, e := os.Stat(pilotpackage.CatalogInput); e == nil {
			catalog = pilotpackage.CatalogInput
		} else if !os.IsNotExist(e) {
			log.Fatal(invalid)
		}
		if e := preparePackage(pilotpackage.Input, pilotpackage.Parent, catalog, os.Getenv("DELEGROVE_POD_IP"), pilotpackage.Observations, pilotpackage.TransferParent, os.Getenv("DELEGROVE_CONTROLLER_ORIGIN"), os.Getenv("DELEGROVE_GATEWAY_NAMESPACE"), os.Getenv("DELEGROVE_VERIFICATION_ENDPOINTS"), os.Getenv("DELEGROVE_WORKSPACE_RUN_MODE"), os.Getenv("DELEGROVE_OWNER_MANAGEMENT_ORIGIN")); e != nil {
			log.Fatal(invalid)
		}
		log.Print("Private disposable package files staged; live preflight still required")
		return
	}
	c, e := readConfig(*path)
	if e != nil {
		log.Fatal(e)
	}
	if *renderAdmission {
		items, e := kube.WorkspaceManagementAdmissionObjects(c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ManagementAccount.Namespace, c.ManagementAccount.Name)
		if e != nil {
			log.Fatal(invalid)
		}
		runtimeItems, e := kube.WorkspaceRuntimeAdmissionObjects(c.Sandbox, c.RuntimeImages, c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ProbeAccount.Namespace, c.ProbeAccount.Name)
		if e != nil || renderObjectList(append(items, runtimeItems...)) != nil {
			log.Fatal(invalid)
		}
		return
	}
	if *render {
		if e = renderRoles(c); e != nil {
			log.Fatal(invalid)
		}
		return
	}
	if *renderStorage {
		items, e := storageRoleObjects(c, account{Namespace: *storageNamespace, Name: *storageAccount})
		if e != nil || renderObjectList(items) != nil {
			log.Fatal(invalid)
		}
		return
	}
	s, e := c.load()
	if e != nil {
		log.Fatal(invalid)
	}
	defer s.clearKeys()
	if *check {
		// Validate the actual constructors (policy and keys) without a database or
		// network call. Full installation verification is a separate startup step.
		if !supportedPolicy(s.policy, c.InferenceConnection) || broker.ValidatePolicy(s.policy) != nil || artifact.ValidateResultKeyring(s.keyring) != nil {
			log.Fatal(invalid)
		}
		if artifact.CheckPatchRuntime(context.Background()) != nil {
			log.Fatal("private control requires Git and writable isolated patch scratch")
		}
		log.Print("Private disposable configuration files and patch runtime validated; no listener or installation verified")
		return
	}
	dsn := os.Getenv("WORKSPACE_CONTROL_DATABASE_URL")
	if dsn == "" || os.Getenv("ALLOW_LOCAL_DEV") == "1" {
		log.Fatal("explicit WORKSPACE_CONTROL_DATABASE_URL and no local-development mode required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		log.Fatal("private control database connection failed")
	}
	pool, e := db.DB()
	if e != nil {
		log.Fatal("private control database connection failed")
	}
	defer pool.Close()
	pool.SetMaxOpenConns(2*c.ManagementConcurrency + 8)
	pool.SetMaxIdleConns(c.ManagementConcurrency + 2)
	if e = broker.CheckWorkspaceControlRole(db.WithContext(ctx), c.DatabaseRole); e != nil {
		log.Fatal(e)
	}
	if e = runControl(ctx, db, c, s); e != nil {
		log.Fatal(e)
	}
}

// The exact existing static provisioner role is independent of execution ID.
// No additional capability is introduced. Use a valid synthetic plan only
// to validate the installation template; no claim or execution is created.
func storageRoleObjects(c config, storage account) ([]runtime.Object, error) {
	if !storage.valid(c.ControlNamespace, c.Sandbox.Namespace) || strings.HasPrefix(storage.Name, "dg-cap-") ||
		storage == c.ManagementAccount || storage == c.InspectionAccount || storage == c.ProbeAccount {
		return nil, invalid
	}
	p := c.StorageTemplate
	p.ExecutionID, p.LaunchFence, p.SizeMiB = uuid.New(), 1, 1
	return kube.WorkspaceAccessObjects(p, storage.Namespace, storage.Name)
}

func renderRoles(c config) error {
	management, e := kube.WorkspaceManagementAccessObjects(c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ManagementAccount.Namespace, c.ManagementAccount.Name)
	if e != nil {
		return e
	}
	inspection, e := kube.WorkspaceInspectionAccessObjects(c.StorageTemplate, c.InspectionAccount.Namespace, c.InspectionAccount.Name)
	if e != nil {
		return e
	}
	probe, e := c.Sandbox.Objects(c.ProbeAccount.Namespace, c.ProbeAccount.Name)
	if e != nil {
		return e
	}
	items := append(management, inspection...)
	for _, object := range probe {
		switch object.(type) {
		case *rbac.Role, *rbac.RoleBinding, *rbac.ClusterRole, *rbac.ClusterRoleBinding:
			items = append(items, object)
		}
	}
	return renderObjectList(items)
}

func renderObjectList(items []runtime.Object) error {
	if len(items) == 0 {
		return errors.New("no reviewed role objects")
	}
	out := struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Items      any    `json:"items"`
	}{"v1", "List", items}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
