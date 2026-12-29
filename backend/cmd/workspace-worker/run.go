package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"gorm.io/gorm"
	auth "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	authclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	storageclient "k8s.io/client-go/kubernetes/typed/storage/v1"
	"k8s.io/client-go/rest"
)

// These are the reviewed static storage provisioner privileges. The
// runtime's per-execution phase and reclaim clients are issued separately.
func storageAPI(ctx context.Context, o leaseworker.DisposableWorkspaceOptions, token string) (kube.WorkspaceAPI, error) {
	fail := errors.New("restricted workspace storage identity or installation unavailable")
	cfg, e := storageREST(o, token)
	if e != nil {
		return kube.WorkspaceAPI{}, fail
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	httpClient, e := rest.HTTPClientFor(cfg)
	if e != nil {
		return kube.WorkspaceAPI{}, fail
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	a, e := authclient.NewForConfigAndClient(cfg, httpClient)
	if e != nil {
		return kube.WorkspaceAPI{}, fail
	}
	p := o.StorageTemplate
	// Fail before allocating anything if the storage credential has broad
	// workload or grant management rights. These representative checks
	// complement, not replace, the operator's separate RBAC review.
	checks := []struct {
		want                                        bool
		group, resource, sub, verb, namespace, name string
	}{
		{true, "", "namespaces", "", "get", "", p.Namespace},
		{true, "", "persistentvolumeclaims", "", "create", p.Namespace, ""},
		{true, "", "persistentvolumeclaims", "", "get", p.Namespace, "dg-storage-scope-check"},
		{true, "", "persistentvolumes", "", "get", "", "dg-storage-scope-check"},
		{true, "storage.k8s.io", "storageclasses", "", "get", "", p.Storage.ClassName},
		{true, "storage.k8s.io", "csidrivers", "", "get", "", p.Storage.DriverName},
		{false, "", "persistentvolumeclaims", "", "delete", p.Namespace, "dg-storage-scope-check"},
		{false, "", "persistentvolumeclaims", "", "patch", p.Namespace, "dg-storage-scope-check"},
		{false, "", "persistentvolumeclaims", "", "create", o.ControlNamespace, ""},
		{false, "", "persistentvolumes", "", "list", "", ""},
		{false, "", "persistentvolumes", "", "delete", "", "dg-storage-scope-check"},
		{false, "", "persistentvolumes", "", "patch", "", "dg-storage-scope-check"},
		{false, "", "pods", "", "create", p.Namespace, ""},
		{false, "", "pods", "exec", "create", p.Namespace, "dg-storage-scope-check"},
		{false, "", "secrets", "", "create", p.Namespace, ""},
		{false, "", "secrets", "", "get", p.Namespace, "dg-storage-scope-check"},
		{false, "", "secrets", "", "list", p.Namespace, ""},
		{false, "", "serviceaccounts", "token", "create", o.ControlNamespace, "dg-storage-scope-check"},
		{false, "rbac.authorization.k8s.io", "roles", "", "create", p.Namespace, ""},
		{false, "rbac.authorization.k8s.io", "rolebindings", "", "create", p.Namespace, ""},
		{false, "rbac.authorization.k8s.io", "clusterroles", "", "create", "", ""},
		{false, "rbac.authorization.k8s.io", "clusterrolebindings", "", "create", "", ""},
	}
	for _, c := range checks {
		review, e := a.SelfSubjectAccessReviews().Create(ctx, &auth.SelfSubjectAccessReview{Spec: auth.SelfSubjectAccessReviewSpec{ResourceAttributes: &auth.ResourceAttributes{Group: c.group, Resource: c.resource, Subresource: c.sub, Verb: c.verb, Namespace: c.namespace, Name: c.name}}}, meta.CreateOptions{})
		if e != nil || review == nil || review.Status.EvaluationError != "" || review.Status.Allowed != c.want {
			return kube.WorkspaceAPI{}, fail
		}
	}
	core, e := coreclient.NewForConfigAndClient(cfg, httpClient)
	if e != nil {
		return kube.WorkspaceAPI{}, fail
	}
	storage, e := storageclient.NewForConfigAndClient(cfg, httpClient)
	if e != nil {
		return kube.WorkspaceAPI{}, fail
	}
	api := kube.WorkspaceAPI{Namespaces: core.Namespaces(), Claims: core.PersistentVolumeClaims(p.Namespace), Volumes: core.PersistentVolumes(), Classes: storage.StorageClasses(), Drivers: storage.CSIDrivers()}
	if e = api.CheckWorkspaceInstallation(ctx, p); e != nil {
		return kube.WorkspaceAPI{}, fail
	}
	return api, nil
}

func runWorkspace(ctx context.Context, db *gorm.DB, c config, packageReady bool) error {
	o, v, token, e := c.loadStartup()
	if e != nil {
		return e
	}
	startup, cancel := context.WithTimeout(ctx, 60*time.Second)
	o.StorageAPI, e = storageAPI(startup, o, token)
	cancel()
	token = ""
	if e != nil {
		return e
	}
	verify, cancel := context.WithTimeout(ctx, 8*time.Minute)
	o.Verification, e = verification.Verify(verify, v, os.Stdout)
	cancel()
	if e != nil {
		return errors.New("live disposable verification failed; no workspace claimed")
	}
	startup, cancel = context.WithTimeout(ctx, 30*time.Second)
	_, reader, e := o.Verification.Recheck(startup)
	if e == nil {
		o.RuntimeClass, e = reader.RuntimeClasses.Get(startup, c.Sandbox.RuntimeClass, meta.GetOptions{})
	}
	if e != nil {
		cancel()
		return errors.New("verified runtime class unavailable")
	}
	worker, e := leaseworker.NewDisposableWorkspaceWorker(startup, db, o)
	cancel()
	if e != nil {
		return errors.New("verified disposable worker assembly failed; no workspace claimed")
	}
	defer worker.Close()
	if packageReady {
		if e = markPackageReady(); e != nil {
			return e
		}
		defer clearPackageReady()
	}
	log.Print("Disposable private workspace worker started; public workspace assignment remains disabled")
	return worker.Run(ctx)
}
