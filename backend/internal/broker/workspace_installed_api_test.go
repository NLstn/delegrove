package broker

// The API is the genuine preview chart in a separate disposable namespace.
// Only the test's synthetic queue helper assigns a workspace; API admission
// remains demo-only. The installed browser API must authorize the actual
// encrypted artifact, not a local ResultStore call standing in for it.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	yaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
)

type installedAPI struct {
	base            string
	client          *http.Client
	alice, bob      *http.Cookie
	directTLS       bool
	desktopPair     func(context.Context) (*installedAPI, *installedAPI)
	privateGateway  func(context.Context) *installedAPI
	desktopIdentity func(context.Context)
}

func installedAPIRole(t *testing.T, admin *gorm.DB, migrationDSN string) string {
	t.Helper()
	var schema string
	combinedMust(t, admin.Raw("SELECT current_schema()").Scan(&schema).Error)
	if !regexp.MustCompile(`^broker_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("wrong API fixture schema")
	}
	migration, e := url.Parse(migrationDSN)
	combinedMust(t, e)
	var owner string
	combinedMust(t, admin.Raw("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname=?", schema).Scan(&owner).Error)
	if migration.User == nil || migration.User.Username() != owner || !strings.HasPrefix(owner, "workspace_migration_") || migration.Query().Get("search_path") != schema {
		t.Fatal("independent installed migration owner not proven")
	}
	role := "workspace_api_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	pw := strings.ReplaceAll(uuid.NewString(), "-", "")
	combinedMust(t, admin.Exec("CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"'").Error)
	t.Cleanup(func() {
		if e := admin.Exec("DROP OWNED BY " + role).Error; e != nil {
			t.Error("could not drop API fixture grants")
		}
		if e := admin.Exec("DROP ROLE " + role).Error; e != nil {
			t.Error("could not drop API fixture role")
		}
	})
	for _, stmt := range []string{"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + role,
		"REVOKE INSERT, UPDATE, DELETE ON schema_revisions FROM " + role,
		"REVOKE ALL ON operator_audit_events, publication_approvals, publication_operations, publication_plan_pins, publication_step_intents, publication_step_receipts, management_login_sessions, interactive_cursors, interactive_segment_cursors, interactive_events, interactive_commands, interactive_permissions, interactive_runtime_grants, interactive_native_sessions, interactive_native_checkpoints, interactive_suspend_intents, interactive_resume_intents, interactive_resume_deliveries, interactive_resume_delivery_sents, interactive_resume_import_proofs, interactive_resume_activation_proofs, workspace_resume_plan_pins, workspace_resume_admissions, interactive_workspace_checkpoints, interactive_workspace_checkpoint_proofs, interactive_suspend_stop_proofs, interactive_finishes, interactive_finish_proofs FROM " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA " + schema + " TO " + role} {
		combinedMust(t, admin.Exec(stmt).Error)
	}
	dsn := *migration
	dsn.User = url.UserPassword(role, pw)
	db, e := gorm.Open(postgres.Open(dsn.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("restricted synthetic API role could not connect")
	}
	pool, e := db.DB()
	combinedMust(t, e)
	defer pool.Close()
	combinedMust(t, model.CheckManagedManagementRole(db))
	for _, grant := range []string{"SELECT (intent_json) ON publication_approvals", "INSERT ON publication_operations", "SELECT ON publication_step_receipts"} {
		combinedMust(t, admin.Exec("GRANT "+grant+" TO "+role).Error)
		if model.CheckManagedManagementRole(db) == nil {
			t.Fatal("managed API accepted publication privilege")
		}
		combinedMust(t, admin.Exec("REVOKE "+grant+" FROM "+role).Error)
		combinedMust(t, model.CheckManagedManagementRole(db))
	}
	combinedMust(t, admin.Exec("GRANT SELECT ON management_login_sessions TO "+role).Error)
	if model.CheckManagedManagementRole(db) == nil {
		t.Fatal("management API accepted private login projection access")
	}
	combinedMust(t, admin.Exec("REVOKE SELECT ON management_login_sessions FROM "+role).Error)
	combinedMust(t, model.CheckManagedManagementRole(db))
	combinedMust(t, admin.Exec("GRANT EXECUTE ON FUNCTION prepare_interactive_resume_execution(uuid,uuid,text) TO "+role).Error)
	if model.CheckManagedManagementRole(db) == nil {
		t.Fatal("management API accepted private resume preparation")
	}
	combinedMust(t, admin.Exec("REVOKE EXECUTE ON FUNCTION prepare_interactive_resume_execution(uuid,uuid,text) FROM "+role).Error)
	combinedMust(t, model.CheckManagedManagementRole(db))
	combinedMust(t, admin.Exec("GRANT EXECUTE ON FUNCTION admit_interactive_resume_execution(uuid,uuid,text) TO "+role).Error)
	if model.CheckManagedManagementRole(db) == nil {
		t.Fatal("management API accepted private resume admission")
	}
	combinedMust(t, admin.Exec("REVOKE EXECUTE ON FUNCTION admit_interactive_resume_execution(uuid,uuid,text) FROM "+role).Error)
	combinedMust(t, model.CheckManagedManagementRole(db))
	combinedMust(t, admin.Exec("GRANT SELECT ON workspace_resume_admissions TO "+role).Error)
	if model.CheckManagedManagementRole(db) == nil {
		t.Fatal("management API accepted admission row access")
	}
	combinedMust(t, admin.Exec("REVOKE SELECT ON workspace_resume_admissions FROM "+role).Error)
	combinedMust(t, model.CheckManagedManagementRole(db))

	return dsn.String()
}

func TestInstalledAPIPrivateResumeRole(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, dsn := brokerDBWithOwner(t, true)
	if roleDSN := installedAPIRole(t, db, dsn); roleDSN == "" {
		t.Fatal("restricted fixture API role not provisioned")
	}
}

// The private chart accepts explicit protocol rules. The public preview
// chart has a different strict schema: CIDR/port only, with TCP rendered by
// the chart. Adapt exactly those TCP host rules; never discard an unknown
// protocol, broaden a CIDR or weaken the chart's schema to fit the fixture.
type previewTCPEgress struct {
	CIDR string `json:"cidr"`
	Port int    `json:"port"`
}

func installedAPIChartValues(image, issuerURL, vaultURL, pgIP string, upstreamEgress []map[string]any) (map[string]any, error) {
	hostRule := func(cidr string, port int) (previewTCPEgress, error) {
		ip, network, e := net.ParseCIDR(cidr)
		if e != nil || ip.To4() == nil || !ip.IsPrivate() || network.String() != cidr || !strings.HasSuffix(cidr, "/32") || port < 1 || port > 65535 {
			return previewTCPEgress{}, fmt.Errorf("invalid synthetic preview TCP host rule")
		}
		return previewTCPEgress{CIDR: cidr, Port: port}, nil
	}
	apiEgress := make([]previewTCPEgress, 0, len(upstreamEgress)+1)
	for _, rule := range upstreamEgress {
		cidr, cidrOK := rule["cidr"].(string)
		port, portOK := rule["port"].(int)
		protocol, protocolOK := rule["protocol"].(string)
		if len(rule) != 3 || !cidrOK || !portOK || !protocolOK || protocol != "TCP" {
			return nil, fmt.Errorf("unsupported private fixture egress rule for preview")
		}
		tcp, e := hostRule(cidr, port)
		if e != nil {
			return nil, e
		}
		apiEgress = append(apiEgress, tcp)
	}
	issuer, e := url.Parse(issuerURL)
	if e != nil || issuer.Scheme != "https" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, fmt.Errorf("invalid synthetic OIDC endpoint")
	}
	port, e := strconv.Atoi(issuer.Port())
	if e != nil {
		return nil, fmt.Errorf("invalid synthetic OIDC port")
	}
	oidcRule, e := hostRule(issuer.Hostname()+"/32", port)
	if e != nil {
		return nil, e
	}
	apiEgress = append(apiEgress, oidcRule)
	dbRule, e := hostRule(pgIP+"/32", 5432)
	if e != nil {
		return nil, e
	}
	return map[string]any{
		"image": image, "publicOrigin": installedPublicOrigin, "trustBundleConfigMap": "synthetic-trust", "nodeSelector": map[string]string{"delegrove.io/trusted-pool": "workspace-chart-fixture"},
		"oidc":      map[string]any{"issuer": issuer.String(), "clientID": installedOIDCClient, "clientSecretRef": "oidc-client", "allowedEmails": "alice@example.test,bob@example.test"},
		"database":  map[string]any{"migrationSecretRef": "migration-db", "apiSecretRef": "api-db", "egress": []previewTCPEgress{dbRule}},
		"apiEgress": apiEgress,
		"broker":    map[string]any{"enabled": true, "policyConfigMap": "broker-policy", "vaultOrigin": vaultURL, "vaultMount": "secret", "vaultTokenSecretRef": "vault-token"},
		"results":   map[string]any{"enabled": true, "keyringSecretRef": "result-keyring"},
		"worker":    map[string]any{"enabled": false},
	}, nil
}

// Use the very same values generator as the live installation. The
// checksum-verified Helm binary is supplied by the disposable CI script.
func TestInstalledAPIChartValues(t *testing.T) {
	image := "registry.example.test:5000/delegrove-platform@sha256:" + strings.Repeat("a", 64)
	issuer, vault, pgIP := "https://172.18.0.1:12345", "https://172.18.0.1:8200", "172.18.0.2"
	upstream := []map[string]any{
		{"cidr": installedGitHubIP + "/32", "port": 443, "protocol": "TCP"},
		{"cidr": "172.18.0.1/32", "port": 8200, "protocol": "TCP"},
	}
	values, e := installedAPIChartValues(image, issuer, vault, pgIP, upstream)
	combinedMust(t, e)
	for _, bad := range []map[string]any{
		{"cidr": installedGitHubIP + "/32", "port": 443, "protocol": "UDP"},
		{"cidr": "10.96.88.0/24", "port": 443, "protocol": "TCP"},
		{"cidr": installedGitHubIP + "/32", "port": 0, "protocol": "TCP"},
		{"cidr": installedGitHubIP + "/32", "port": 443},
	} {
		if _, e := installedAPIChartValues(image, issuer, vault, pgIP, []map[string]any{bad}); e == nil {
			t.Fatal("invalid fixture rule accepted")
		}
	}
	helm := os.Getenv("DELEGROVE_WORKSPACE_LIVE_HELM")
	if helm == "" {
		return // validation above still runs in the ordinary Go suite
	}
	if !filepath.IsAbs(helm) {
		t.Fatal("absolute verified Helm required")
	}
	raw, e := json.Marshal(values)
	combinedMust(t, e)
	vfile := filepath.Join(t.TempDir(), "values.json")
	combinedMust(t, os.WriteFile(vfile, raw, 0600))
	chart, e := filepath.Abs("../../../deploy/helm/delegrove")
	combinedMust(t, e)
	for _, extra := range [][]string{{"--set", "api.enabled=false,results.enabled=false"}, nil} {
		cmd := exec.CommandContext(t.Context(), helm, append([]string{"template", "installed-api", chart, "-f", vfile}, extra...)...)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("fixture chart render failed: %v: %s", e, out)
		}
		dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
		found := false
		for {
			var doc json.RawMessage
			e := dec.Decode(&doc)
			if e == io.EOF {
				break
			}
			combinedMust(t, e)
			var kind struct{ Kind string }
			combinedMust(t, json.Unmarshal(doc, &kind))
			if kind.Kind != "NetworkPolicy" {
				continue
			}
			var policy networking.NetworkPolicy
			combinedMust(t, json.Unmarshal(doc, &policy))
			if policy.Spec.PodSelector.MatchLabels["app.kubernetes.io/component"] != "api" {
				continue
			}
			found = true
			want := map[previewTCPEgress]bool{{CIDR: pgIP + "/32", Port: 5432}: true, {CIDR: installedGitHubIP + "/32", Port: 443}: true, {CIDR: "172.18.0.1/32", Port: 8200}: true, {CIDR: "172.18.0.1/32", Port: 12345}: true}
			for _, rule := range policy.Spec.Egress {
				for _, peer := range rule.To {
					if peer.IPBlock == nil {
						continue
					} // chart's existing DNS selectors
					if len(rule.Ports) != 1 || rule.Ports[0].Protocol == nil || *rule.Ports[0].Protocol != core.ProtocolTCP || rule.Ports[0].Port == nil {
						t.Fatal("preview host rule was not restricted to TCP")
					}
					key := previewTCPEgress{CIDR: peer.IPBlock.CIDR, Port: rule.Ports[0].Port.IntValue()}
					if !want[key] {
						t.Fatal("unexpected preview host/port")
					}
					delete(want, key)
				}
			}
			if len(want) != 0 {
				t.Fatal("missing preview host/port")
			}
		}
		if !found {
			t.Fatal("API network policy missing")
		}
	}
	t.Log("Exact installed API values render in migration-only and API modes with unchanged TCP host egress.")
}

const installedManagementDisabled = "api.enabled=false,results.enabled=false,ownerManagement.enabled=false,ownerManagement.restorable=false,ownerManagement.binding=,ownerManagement.serviceIP=,ownerManagement.clientSecretRef=,ownerManagement.controlNamespace=,ownerManagement.controlRelease=,desktopQualification.enabled=false,desktopQualification.tlsSecretRef="

func installedManagementAPIValues(binding, serviceIP, trustedNS string) map[string]any {
	return map[string]any{"enabled": true, "binding": binding, "serviceIP": serviceIP, "clientSecretRef": "management-client", "controlNamespace": trustedNS, "controlRelease": "installed-pilot"}
}

func TestInstalledManagementAPIChartValues(t *testing.T) {
	helm := os.Getenv("DELEGROVE_WORKSPACE_LIVE_HELM")
	if helm == "" {
		t.Skip("requires checksum-verified local Helm")
	}
	image := "registry.example.test:5000/delegrove-platform@sha256:" + strings.Repeat("a", 64)
	v, e := installedAPIChartValues(image, "https://172.18.0.1:12345", "https://172.18.0.1:8200", "172.18.0.2", []map[string]any{{"cidr": installedGitHubIP + "/32", "port": 443, "protocol": "TCP"}})
	combinedMust(t, e)
	v["ownerManagement"] = installedManagementAPIValues("sha256:"+strings.Repeat("b", 64), installedManagementIP, "delegrove-trusted-installed-fixture")
	raw, e := json.Marshal(v)
	combinedMust(t, e)
	p := filepath.Join(t.TempDir(), "values.json")
	combinedMust(t, os.WriteFile(p, raw, 0600))
	chart, e := filepath.Abs("../../../deploy/helm/delegrove")
	combinedMust(t, e)
	for _, mode := range []bool{false, true} {
		args := []string{"template", "installed-api", chart, "-n", "delegrove-api-installed-fixture", "-f", p, "--set", "ownerManagement.restorable=true"}
		if !mode {
			args = append(args, "--set", installedManagementDisabled)
		}
		raw, e := exec.CommandContext(t.Context(), helm, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("installed management chart render failed: %v: %s", e, raw)
		}
		if bytes.Contains(raw, []byte("OWNER_MANAGEMENT_ORIGIN")) != mode || bytes.Contains(raw, []byte("OWNER_MANAGEMENT_RESTORABLE")) != mode || bytes.Contains(raw, []byte("port: 9445")) != mode {
			t.Fatal("management unexpectedly enabled/disabled in exact fixture values")
		}
	}
	v["desktopQualification"] = map[string]any{"enabled": true, "tlsSecretRef": "desktop-fixture-tls"}
	raw, e = json.Marshal(v)
	combinedMust(t, e)
	combinedMust(t, os.WriteFile(p, raw, 0600))
	for _, enabled := range []bool{false, true} {
		args := []string{"template", "installed-api", chart, "-n", "delegrove-api-installed-fixture", "-f", p}
		if !enabled {
			args = append(args, "--set", installedManagementDisabled)
		}
		raw, e := exec.CommandContext(t.Context(), helm, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("installed direct TLS chart render failed: %v: %s", e, raw)
		}
		if bytes.Contains(raw, []byte("DESKTOP_QUALIFICATION_CONFIRM_DISPOSABLE")) != enabled ||
			bytes.Contains(raw, []byte("scheme: HTTPS")) != enabled ||
			bytes.Contains(raw, []byte("name: https, port: 8080, targetPort: https")) != enabled ||
			bytes.Contains(raw, []byte("secretName: \"desktop-fixture-tls\"")) != enabled ||
			bytes.Contains(raw, []byte("kind: Ingress")) {
			t.Fatal("direct TLS fixture unexpectedly enabled/disabled or exposed")
		}
	}
	for _, bad := range []string{"worker.enabled=true", "ingress.controllerNamespace=untrusted", "desktopQualification.tlsSecretRef=management-client", "publicOrigin=https://example.com"} {
		args := []string{"template", "installed-api", chart, "-n", "delegrove-api-installed-fixture", "-f", p, "--set", bad}
		if e := exec.CommandContext(t.Context(), helm, args...).Run(); e == nil {
			t.Fatal("unsafe direct TLS fixture values accepted", bad)
		}
	}
}

// The synthetic Desktop public listener has its own disposable TLS CA and
// server key, never the private controller or provider CA. The client
// maps only the exact reserved fixture origin to its private port-forward.
func installedDesktopTLS(t *testing.T) (map[string][]byte, *x509.CertPool) {
	t.Helper()
	ca := makeWorkloadCAWithLifetime(t, 4*time.Hour)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	u, e := url.Parse(installedPublicOrigin)
	combinedMust(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{u.Hostname()}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	combinedMust(t, e)
	keyRaw, e := x509.MarshalPKCS8PrivateKey(key)
	combinedMust(t, e)
	defer clear(keyRaw)
	bundle := map[string][]byte{"tls.crt": append(installedPEMCert(raw), installedPEMCert(ca.cert.Raw)...), "tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyRaw})}
	return bundle, ca.pool
}
func installedDesktopTransport(t *testing.T, forward string, roots *x509.CertPool) *http.Transport {
	t.Helper()
	u, e := url.Parse(forward)
	combinedMust(t, e)
	if roots == nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "" || u.User != nil || u.RawQuery != "" {
		t.Fatal("not exact private fixture port-forward")
	}
	origin, e := url.Parse(installedPublicOrigin)
	combinedMust(t, e)
	expected := net.JoinHostPort(origin.Hostname(), "443")
	dialer := net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, MaxResponseHeaderBytes: 1 << 20, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != expected {
			return nil, fmt.Errorf("non-fixture API destination")
		}
		return dialer.DialContext(ctx, network, u.Host)
	}}
}

// A local regression of the installed fixture's exact dial mapping and
// browser proxy transport; no DNS lookup or skipped certificate check.
func TestInstalledDesktopTransport(t *testing.T) {
	bundle, roots := installedDesktopTLS(t)
	pair, e := tls.X509KeyPair(bundle["tls.crt"], bundle["tls.key"])
	combinedMust(t, e)
	clear(bundle["tls.key"])
	var calls atomic.Int32
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Host != strings.TrimPrefix(installedPublicOrigin, "https://") || r.TLS == nil || r.TLS.Version < tls.VersionTLS12 {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	up.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	up.StartTLS()
	defer up.Close()
	transport := installedDesktopTransport(t, "http://"+strings.TrimPrefix(up.URL, "https://"), roots)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, e := client.Get(installedPublicOrigin + "/healthz")
	combinedMust(t, e)
	response.Body.Close()
	if response.StatusCode != 204 || calls.Load() != 1 {
		t.Fatal("exact fixture TLS mapping failed")
	}
	if response, e = client.Get("https://elsewhere.test/healthz"); e == nil {
		response.Body.Close()
		t.Fatal("non-fixture DNS destination accepted")
	}
	if calls.Load() != 1 {
		t.Fatal("non-fixture request reached local endpoint")
	}
	untrusted := installedDesktopTransport(t, "http://"+strings.TrimPrefix(up.URL, "https://"), x509.NewCertPool())
	defer untrusted.CloseIdleConnections()
	if res, e := (&http.Client{Transport: untrusted, Timeout: 3 * time.Second}).Get(installedPublicOrigin + "/healthz"); e == nil {
		res.Body.Close()
		t.Fatal("untrusted fixture certificate accepted")
	}
	if calls.Load() != 1 {
		t.Fatal("untrusted TLS reached application")
	}
	u, e := url.Parse(installedPublicOrigin)
	combinedMust(t, e)
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = transport
	req := httptest.NewRequest("GET", installedPublicOrigin+"/healthz", nil)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, req)
	if w.Code != 204 || calls.Load() != 2 {
		t.Fatal("browser fixture reverse proxy did not preserve exact pinned TLS origin")
	}
}

func startInstalledAPI(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, trustedNS, kubeconfig, kubeContext, helm, image string, providers *installedProviders, f *githubBrokerFixture, key []byte, upstreamEgress []map[string]any, management *installedManagementFixture) *installedAPI {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !strings.HasPrefix(trustedNS, "delegrove-trusted-installed-") || providers.oidc == nil || providers.migrationDSN == "" {
		t.Fatal("not an installed API qualification")
	}
	ns := "delegrove-api-installed-" + strings.TrimPrefix(trustedNS, "delegrove-trusted-installed-")
	apiNS, e := admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns, Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}}}, meta.CreateOptions{})
	combinedMust(t, e)
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if e := admin.CoreV1().Namespaces().Delete(c, ns, meta.DeleteOptions{}); e != nil {
			t.Error("could not delete installed synthetic API namespace")
		}
	})
	apiDSN := installedAPIRole(t, f.f.db, providers.migrationDSN)
	installedFixtureSecret(t, ctx, admin, ns, "migration-db", map[string][]byte{"database-url": []byte(providers.migrationDSN)})
	installedFixtureSecret(t, ctx, admin, ns, "api-db", map[string][]byte{"database-url": []byte(apiDSN)})
	installedFixtureSecret(t, ctx, admin, ns, "oidc-client", map[string][]byte{"client-secret": []byte(providers.oidc.secret)})
	token, e := os.ReadFile(providers.vaultTokenPath)
	combinedMust(t, e)
	installedFixtureSecret(t, ctx, admin, ns, "vault-token", map[string][]byte{"token": token})
	keys, e := json.Marshal(artifact.ResultKeyring{Active: "combined-fixture", Keys: map[string][]byte{"combined-fixture": key}})
	combinedMust(t, e)
	installedFixtureSecret(t, ctx, admin, ns, "result-keyring", map[string][]byte{"keyring.json": keys})
	policy, e := json.Marshal(f.policy)
	combinedMust(t, e)
	_, e = admin.CoreV1().ConfigMaps(ns).Create(ctx, &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: "broker-policy"}, Immutable: combinedPtr(true), Data: map[string]string{"policy.json": string(policy)}}, meta.CreateOptions{})
	combinedMust(t, e)
	_, e = admin.CoreV1().ConfigMaps(ns).Create(ctx, &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: "synthetic-trust"}, Immutable: combinedPtr(true), Data: map[string]string{"ca-bundle.pem": string(installedPEMCert(providers.root.cert.Raw))}}, meta.CreateOptions{})
	combinedMust(t, e)
	values, e := installedAPIChartValues(image, providers.oidc.server.URL, providers.vaultEndpoint.URL, os.Getenv("DELEGROVE_WORKSPACE_LIVE_PG_IP"), upstreamEgress)
	combinedMust(t, e)
	var desktopRoots *x509.CertPool
	if management != nil {
		if management.apiNamespace != ns {
			t.Fatal("wrong management API namespace")
		}
		installedFixtureSecret(t, ctx, admin, ns, "management-client", management.clientFiles)
		values["ownerManagement"] = installedManagementAPIValues(management.binding, management.serviceIP, trustedNS)
		bundle, roots := installedDesktopTLS(t)
		installedFixtureSecret(t, ctx, admin, ns, "desktop-fixture-tls", bundle)
		clear(bundle["tls.key"])
		desktopRoots = roots
		values["desktopQualification"] = map[string]any{"enabled": true, "tlsSecretRef": "desktop-fixture-tls"}
		if management.restorable {
			values["ownerManagement"].(map[string]any)["restorable"] = true
		}
	}
	migrationOverrides := "api.enabled=false,results.enabled=false"
	if management != nil {
		migrationOverrides = installedManagementDisabled
	}

	raw, e := json.Marshal(values)
	combinedMust(t, e)
	vfile := filepath.Join(t.TempDir(), "values.json")
	combinedMust(t, os.WriteFile(vfile, raw, 0600))
	chart, e := filepath.Abs("../../../deploy/helm/delegrove")
	combinedMust(t, e)
	// Validate the exact dynamic values in both chart modes before installing.
	for _, args := range [][]string{{"--set", migrationOverrides}, nil} {
		cmd := exec.CommandContext(ctx, helm, append([]string{"template", "installed-api", chart, "-n", ns, "-f", vfile}, args...)...)
		if _, e := cmd.Output(); e != nil {
			// Template values contain only synthetic destinations and Secret
			// names. The chart does not contain any Secret values.
			if failure, ok := e.(*exec.ExitError); ok {
				t.Logf("installed chart schema diagnostic: %.2048s", failure.Stderr)
			}
			t.Fatal("installed API chart preflight failed:", e)
		}
	}
	helmRun := func(c context.Context, args ...string) error {
		cmd := exec.CommandContext(c, helm, append([]string{"--kubeconfig", kubeconfig, "--kube-context", kubeContext, "-n", ns}, args...)...)
		if e := cmd.Run(); e != nil {
			return fmt.Errorf("installed API Helm %s: %w", args[0], e)
		}
		return nil
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if t.Failed() {
			pods, e := admin.CoreV1().Pods(ns).List(c, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=installed-api"})
			if e == nil {
				for _, pod := range pods.Items {
					role := pod.Labels["app.kubernetes.io/component"]
					if role != "api" && role != "migration" {
						continue
					}
					statuses := append(append([]core.ContainerStatus{}, pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...)
					for _, st := range statuses {
						if st.State.Waiting != nil {
							t.Logf("installed API fixture %s/%s waiting: %s", role, st.Name, st.State.Waiting.Reason)
						}
						if st.State.Terminated != nil {
							t.Logf("installed API fixture %s/%s exited: %s (%d)", role, st.Name, st.State.Terminated.Reason, st.State.Terminated.ExitCode)
						}
						if st.Name != "api" && st.Name != "migrate" {
							continue
						}
						log, e := admin.CoreV1().Pods(ns).GetLogs(pod.Name, &core.PodLogOptions{Container: st.Name, TailLines: combinedPtr(int64(20)), LimitBytes: combinedPtr(int64(2048))}).DoRaw(c)
						if e == nil && len(log) > 0 {
							t.Logf("installed synthetic API fixture %s log: %q", role, log)
						}
					}
				}
			}
		}
		if e := helmRun(c, "uninstall", "installed-api", "--wait", "--timeout", "75s", "--ignore-not-found"); e != nil {
			t.Error("installed API chart cleanup failed")
		}
	})
	combinedMust(t, helmRun(ctx, "upgrade", "--install", "installed-api", chart, "-f", vfile, "--set", migrationOverrides, "--wait", "--wait-for-jobs", "--timeout", "5m"))
	combinedMust(t, helmRun(ctx, "upgrade", "installed-api", chart, "-f", vfile, "--wait", "--wait-for-jobs", "--timeout", "5m"))
	// Ensure no public ingress or demo worker is deployed by this fixture.
	workers, e := admin.AppsV1().Deployments(ns).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/component=worker"})
	combinedMust(t, e)
	ingresses, e := admin.NetworkingV1().Ingresses(ns).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(workers.Items) != 0 || len(ingresses.Items) != 0 {
		t.Fatal("unexpected installed API worker or ingress")
	}
	kubectl := os.Getenv("DELEGROVE_WORKSPACE_LIVE_KUBECTL")
	if !filepath.IsAbs(kubectl) {
		t.Fatal("missing verified fixture kubectl")
	}
	timeout := 25 * time.Second
	if management != nil {
		timeout = 100 * time.Second
	}
	api := &installedAPI{client: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	api.base = installedAPILoopbackForward(t, ctx, kubectl, kubeconfig, kubeContext, ns, "service/installed-api-delegrove-api")
	if desktopRoots != nil {
		api.client.Transport = installedDesktopTransport(t, api.base, desktopRoots)
		api.base = installedPublicOrigin
		api.directTLS = true
		initialDeployment, e := admin.AppsV1().Deployments(ns).Get(ctx, installedDesktopAPIDeployment, meta.GetOptions{})
		combinedMust(t, e)
		api.desktopPair = func(pairCtx context.Context) (*installedAPI, *installedAPI) {
			return installedDesktopAPIPair(t, pairCtx, admin, ns, apiNS.UID, initialDeployment.UID, kubeconfig, kubeContext, kubectl, image, desktopRoots, api)
		}
		api.privateGateway = func(gatewayCtx context.Context) *installedAPI {
			return installedPrivateGateway(t, gatewayCtx, admin, ns, apiNS.UID, initialDeployment.UID, kubeconfig, kubeContext, kubectl, image, desktopRoots, api)
		}
	}
	t.Cleanup(api.client.CloseIdleConnections)
	api.request(t, "GET", "/readyz", nil, uuid.Nil, 204)
	page, _ := api.request(t, "GET", "/", nil, uuid.Nil, 200)
	if !bytes.Contains(page, []byte("<script")) {
		t.Fatal("installed API embedded frontend missing")
	}
	api.request(t, "GET", "/odata/Sessions", nil, uuid.Nil, 401)
	api.alice = api.login(t, providers.oidc, "alice", f.f.alice)
	api.bob = api.login(t, providers.oidc, "bob", f.f.bob)
	if api.directTLS {
		t.Log("Actual installed preview API served direct fixture TLS, frontend and two independent OIDC browser sessions")
	} else {
		t.Log("Actual installed preview API served frontend and two independent OIDC browser sessions")
	}
	return api
}

func installedAPILoopbackForward(t *testing.T, ctx context.Context, kubectl, kubeconfig, kubeContext, ns, target string) string {
	t.Helper()
	if !filepath.IsAbs(kubectl) || !strings.HasPrefix(ns, "delegrove-api-installed-") || (target != "service/installed-api-delegrove-api" && !regexp.MustCompile(`^pod/installed-api-delegrove-api-[a-z0-9-]+$`).MatchString(target)) {
		t.Fatal("wrong installed API port-forward target")
	}
	return installedFixtureLoopbackForward(t, ctx, kubectl, kubeconfig, kubeContext, ns, target, 8080)
}

// Call only after verifying the exact fixture namespace and target.
func installedFixtureLoopbackForward(t *testing.T, ctx context.Context, kubectl, kubeconfig, kubeContext, ns, target string, port int) string {
	t.Helper()
	apiTarget := port == 8080 && strings.HasPrefix(ns, "delegrove-api-installed-") && (target == "service/installed-api-delegrove-api" || regexp.MustCompile(`^pod/installed-api-delegrove-api-[a-z0-9-]+$`).MatchString(target))
	gatewayTarget := port == 8443 && strings.HasPrefix(ns, "delegrove-gateway-installed-") && (target == "pod/"+privateGatewayAllowedPod || target == "pod/"+privateGatewayDeniedPod)
	if !filepath.IsAbs(kubectl) || (!apiTarget && !gatewayTarget) {
		t.Fatal("wrong fixture port-forward")
	}
	// No local listening address outside loopback and no production data.
	forwardCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	cmd := exec.CommandContext(forwardCtx, kubectl, "--kubeconfig", kubeconfig, "--context", kubeContext, "-n", ns, "port-forward", "--address=127.0.0.1", target, ":"+strconv.Itoa(port))
	out, e := cmd.StdoutPipe()
	combinedMust(t, e)
	combinedMust(t, cmd.Start())
	t.Cleanup(func() { stop(); _ = cmd.Wait() })
	address := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		re := regexp.MustCompile(`^Forwarding from 127\.0\.0\.1:([0-9]+) -> ` + strconv.Itoa(port) + `$`)
		for scanner.Scan() {
			if m := re.FindStringSubmatch(scanner.Text()); len(m) == 2 {
				select {
				case address <- "http://127.0.0.1:" + m[1]:
				default:
				}
			}
		}
	}()
	select {
	case local := <-address:
		return local
	case <-time.After(30 * time.Second):
		t.Fatal("installed API port-forward not ready")
	case <-ctx.Done():
		t.Fatal("installed API port-forward timed out")
	}
	return ""
}

func (a *installedAPI) request(t *testing.T, method, path string, cookie *http.Cookie, team uuid.UUID, want int) ([]byte, *http.Response) {
	t.Helper()
	return a.requestBody(t, method, path, cookie, team, nil, want)
}

func (a *installedAPI) requestBody(t *testing.T, method, path string, cookie *http.Cookie, team uuid.UUID, body []byte, want int) ([]byte, *http.Response) {
	t.Helper()
	data, res := a.requestRaw(t, method, path, cookie, team, body)
	if res.StatusCode != want {
		t.Fatalf("installed API %s returned %d, want %d", method, res.StatusCode, want)
	}
	return data, res
}

func (a *installedAPI) requestRaw(t *testing.T, method, path string, cookie *http.Cookie, team uuid.UUID, body []byte) ([]byte, *http.Response) {

	t.Helper()
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		t.Fatal("not a local installed API path")
	}
	req, e := http.NewRequest(method, a.base+path, bytes.NewReader(body))
	combinedMust(t, e)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if team != uuid.Nil {
		req.Header.Set("X-Delegrove-Team", team.String())
	}
	if method != "GET" {
		req.Header.Set("Origin", installedPublicOrigin)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, e := a.client.Do(req)
	combinedMust(t, e)
	defer res.Body.Close()
	// Synthetic fixtures are bounded; never dump response bodies/cookies.
	data, e := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	combinedMust(t, e)
	return data, res
}

func (a *installedAPI) login(t *testing.T, f *installedOIDC, user string, scope model.Scope) *http.Cookie {
	t.Helper()
	_, start := a.request(t, "POST", "/auth/login", nil, uuid.Nil, 303)
	location, e := start.Location()
	combinedMust(t, e)
	find := func(r *http.Response, name string) *http.Cookie {
		for _, c := range r.Cookies() {
			if c.Name == name && c.MaxAge > 0 && c.Secure && c.HttpOnly && c.SameSite == http.SameSiteLaxMode && c.Path == "/" && c.Domain == "" {
				return c
			}
		}
		t.Fatal("secure installed browser cookie absent")
		return nil
	}
	attempt := find(start, "__Host-delegrove-login")
	callback := f.authorize(t, location, user)
	_, finish := a.request(t, "GET", callback.RequestURI(), attempt, uuid.Nil, 303)
	if finish.Header.Get("Location") != "/" {
		t.Fatal("installed OIDC callback did not sign in")
	}
	session := find(finish, "__Host-delegrove-session")
	raw, _ := a.request(t, "GET", "/auth/session", session, uuid.Nil, 200)
	var identity struct {
		User *struct {
			ID    string
			Email string
		}
	}
	combinedMust(t, json.Unmarshal(raw, &identity))
	if identity.User == nil || identity.User.ID != scope.Owner.String() || identity.User.Email != user+"@example.test" {
		t.Fatal("installed OIDC login scope mismatch")
	}
	return session
}

func (a *installedAPI) admit(t *testing.T, c liveTeamCase, body []byte) []byte {
	t.Helper()
	cookie := a.alice
	if c.GatewayTeam == "beta" {
		cookie = a.bob
	} else if c.GatewayTeam != "alpha" {
		t.Fatal("unknown synthetic API principal")
	}
	raw, _ := a.requestBody(t, "POST", "/odata/Sessions", cookie, c.Scope.Team, body, 201)
	var session model.Session
	combinedMust(t, json.Unmarshal(raw, &session))
	if session.ExecutionAdapter != model.DemoAdapter || session.ExecutionBinding != "" || session.Status != model.Queued || !c.Scope.Owns(&session) {
		t.Fatal("installed public admission did not stay demo-only")
	}
	return raw
}

func (a *installedAPI) verifyCompleted(t *testing.T, first, second liveTeamCase, results *artifact.ResultStore, ctx context.Context) {
	t.Helper()
	for _, x := range []struct {
		own, foreign liveTeamCase
		cookie       *http.Cookie
	}{{first, second, a.alice}, {second, first, a.bob}} {
		path := "/odata/Sessions(" + x.own.Ref.SessionID.String() + ")"
		raw, _ := a.request(t, "GET", path, x.cookie, x.own.Scope.Team, 200)
		var session model.Session
		combinedMust(t, json.Unmarshal(raw, &session))
		if session.ID != x.own.Ref.SessionID || session.Status != model.Succeeded {
			t.Fatal("API did not show actual installed completion")
		}
		a.request(t, "GET", "/odata/Sessions("+x.foreign.Ref.SessionID.String()+")", x.cookie, x.own.Scope.Team, 404)
		foreignPath := "/artifacts/" + x.foreign.Ref.ExecutionID.String() + "/patch"
		a.request(t, "GET", foreignPath, x.cookie, x.own.Scope.Team, 404)
		a.request(t, "GET", foreignPath, x.cookie, x.foreign.Scope.Team, 403)
		ownPath := "/artifacts/" + x.own.Ref.ExecutionID.String() + "/patch"
		patch, res := a.request(t, "GET", ownPath, x.cookie, x.own.Scope.Team, 200)
		actual, e := results.Get(ctx, x.own.Scope, x.own.Ref.ExecutionID)
		combinedMust(t, e)
		if !bytes.Equal(patch, actual.Patch) || !bytes.Contains(patch, []byte(x.own.Edit)) || res.Header.Get("Content-Type") != "application/octet-stream" || res.Header.Get("Content-Disposition") != fmt.Sprintf("attachment; filename=\"delegrove-%s.patch\"", x.own.Ref.ExecutionID) || res.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal("installed owner patch HTTP download did not match actual collected artifact")
		}
		a.request(t, "GET", ownPath, nil, x.own.Scope.Team, 401)
		usagePath := "/access/usage?team=" + x.own.Scope.Team.String()
		raw, _ = a.request(t, "GET", usagePath, x.cookie, uuid.Nil, 200)
		var usage access.UsageView
		combinedMust(t, json.Unmarshal(raw, &usage))
		found := false
		for _, entry := range usage.Recent {
			if entry.ExecutionID == x.foreign.Ref.ExecutionID {
				t.Fatal("foreign compute receipt leaked")
			}
			if entry.ExecutionID == x.own.Ref.ExecutionID {
				found = entry.SessionID == x.own.Ref.SessionID && entry.Outcome == model.Succeeded && entry.EndReason == model.UsageCompleted && entry.AllocatedSeconds != nil && *entry.AllocatedSeconds > 0
			}
		}
		if !found || usage.Team != nil || usage.Personal.AllocationKnown < 1 {
			t.Fatal("installed API usage omitted owner allocation or exposed unauthorized team total")
		}
		a.request(t, "GET", "/access/usage?team="+x.foreign.Scope.Team.String(), x.cookie, uuid.Nil, 403)
		modelPath := "/access/model-usage?team=" + x.own.Scope.Team.String() + "&session="
		raw, _ = a.request(t, "GET", modelPath+x.own.Ref.SessionID.String(), x.cookie, uuid.Nil, 200)
		var modelUsage access.ModelUsageView
		combinedMust(t, json.Unmarshal(raw, &modelUsage))
		if modelUsage.SessionID == nil || *modelUsage.SessionID != x.own.Ref.SessionID || modelUsage.Personal.Attempts < 1 || len(modelUsage.Recent) < 1 || modelUsage.Team != nil {
			t.Fatal("installed API model attempt usage missing or improperly scoped")
		}
		for _, entry := range modelUsage.Recent {
			if entry.ExecutionID != x.own.Ref.ExecutionID || entry.SessionID != x.own.Ref.SessionID || entry.ModelAlias != x.own.ModelAlias {
				t.Fatal("installed API model usage crossed scope")
			}
		}
		a.request(t, "GET", modelPath+x.foreign.Ref.SessionID.String(), x.cookie, uuid.Nil, 403)

	}
	t.Log("Both installed API sessions could download only their actual owner-scoped encrypted patch and read their own compute/model usage")
}

func (a *installedAPI) verifyRevoked(t *testing.T, first, second liveTeamCase) {
	t.Helper()
	a.request(t, "GET", "/artifacts/"+first.Ref.ExecutionID.String()+"/patch", a.alice, first.Scope.Team, 403)
	a.request(t, "GET", "/odata/Sessions("+first.Ref.SessionID.String()+")", a.alice, first.Scope.Team, 403)
	a.request(t, "GET", "/access/usage?team="+first.Scope.Team.String(), a.alice, uuid.Nil, 403)
	patch, _ := a.request(t, "GET", "/artifacts/"+second.Ref.ExecutionID.String()+"/patch", a.bob, second.Scope.Team, 200)
	if !bytes.Contains(patch, []byte(second.Edit)) {
		t.Fatal("installed API revoked unrelated team access")
	}
	t.Log("Live membership revocation immediately blocked the previous browser's patch and session reads")
}

func (a *installedAPI) logout(t *testing.T, second liveTeamCase) {
	t.Helper()
	a.request(t, "POST", "/auth/logout", a.bob, uuid.Nil, 303)
	a.request(t, "GET", "/artifacts/"+second.Ref.ExecutionID.String()+"/patch", a.bob, second.Scope.Team, 401)
	t.Log("Actual installed API logout revoked its prior browser session")
}

// Exercise the exact server executable and managed migration/API roles on
// loopback without a cluster. Hosted CI separately verifies the Helm topology,
// real OpenBao and actual collected artifact downloads.
func TestInstalledAPIIdentityLocal(t *testing.T)           { testInstalledAPIIdentityLocal(t, false) }
func TestInstalledManagementAPIIdentityLocal(t *testing.T) { testInstalledAPIIdentityLocal(t, true) }
func testInstalledAPIIdentityLocal(t *testing.T, managementEnabled bool) {
	binary := os.Getenv("DELEGROVE_TEST_INSTALLED_API_BINARY")
	if binary == "" || os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL and locally built server")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("explicit local fixture server required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	root := makeWorkloadCA(t)
	oidc := makeInstalledOIDC(t, "127.0.0.1", root)
	db, migrationDSN := brokerDBWithOwner(t, true)
	base := makeBrokerFixtureWithDB(t, nil, db, oidc.server.URL)
	// Match the hosted installation order: controller grants and managed
	// schema recheck precede the separately installed API migration.
	control, controlRole, _ := processControlDBWithDSN(t, db)
	_ = processRole(t, db)
	apiDSN := installedAPIRole(t, db, migrationDSN)
	// Same actual executable migration entry point, restricted owner, no
	// direct runtime migration or DDL marker mutation.
	migrate := exec.CommandContext(ctx, binary, "migrate")
	migrate.Env = []string{"DATABASE_URL=" + migrationDSN}
	if out, e := migrate.CombinedOutput(); e != nil {
		t.Fatalf("actual synthetic migration failed: %v %s", e, out)
	}
	if e := model.RequireManagedSchema(db); e != nil {
		t.Fatal("actual migration did not preserve marker")
	}
	bad := exec.CommandContext(ctx, binary, "migrate")
	bad.Env = []string{"DATABASE_URL=" + apiDSN}
	if bad.Run() == nil {
		t.Fatal("restricted API role migrated managed schema")
	}
	alice, bob := twoTeamProfiles(t, base, "registry.example.test/runner@sha256:"+strings.Repeat("c", 64))
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	combinedMust(t, os.WriteFile(ca, installedPEMCert(root.cert.Raw), 0600))
	combinedMust(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("<script>/* synthetic frontend */</script>"), 0600))
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	combinedMust(t, e)
	addr := listener.Addr().String()
	combinedMust(t, listener.Close())
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = []string{"DATABASE_URL=" + apiDSN, "SCHEMA_MANAGED_EXTERNALLY=1", "RUNNER_MODE=demo", "LISTEN_ADDR=" + addr, "OIDC_ISSUER_URL=" + oidc.server.URL, "OIDC_CLIENT_ID=" + installedOIDCClient, "OIDC_CLIENT_SECRET=" + oidc.secret, "OIDC_ALLOWED_EMAILS=alice@example.test,bob@example.test", "PUBLIC_ORIGIN=" + installedPublicOrigin, "SSL_CERT_FILE=" + ca, "FRONTEND_DIR=" + dir}
	var management *compiledManagementFixture
	if managementEnabled {
		management = setupCompiledManagementFixture(t, db, control, controlRole, base.alice, dir)
		cmd.Env = append(cmd.Env, management.env...)
	}

	logfile, e := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	combinedMust(t, e)
	defer logfile.Close()
	cmd.Stdout, cmd.Stderr = logfile, logfile
	combinedMust(t, cmd.Start())
	defer func() { cancel(); _ = cmd.Wait() }()
	a := &installedAPI{base: "http://" + addr, client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	defer a.client.CloseIdleConnections()
	for deadline := time.Now().Add(20 * time.Second); ; {
		res, e := a.client.Get(a.base + "/readyz")
		if e == nil {
			res.Body.Close()
			if res.StatusCode == 204 {
				break
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			b, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			t.Fatalf("local synthetic API failed startup: %s", bytes.TrimSpace(b))
		}
		time.Sleep(100 * time.Millisecond)
	}
	a.alice = a.login(t, oidc, "alice", base.alice)
	a.bob = a.login(t, oidc, "bob", base.bob)
	for _, c := range []liveTeamCase{{Scope: base.alice, ProfileID: alice, GatewayTeam: "alpha"}, {Scope: base.bob, ProfileID: bob, GatewayTeam: "beta"}} {
		body, e := json.Marshal(map[string]string{"Title": "Synthetic local API", "Prompt": "Synthetic task only", "Repository": "https://github.com/synthetic/example", "RepositoryCommit": strings.Repeat("a", 40), "TeamID": c.Scope.Team.String(), "ProfileID": c.ProfileID.String()})
		combinedMust(t, e)
		raw := a.admit(t, c, body)
		var session model.Session
		combinedMust(t, json.Unmarshal(raw, &session))
		own, foreign, other := a.alice, a.bob, base.bob.Team
		if c.GatewayTeam == "beta" {
			own, foreign, other = a.bob, a.alice, base.alice.Team
		}
		path := "/odata/Sessions(" + session.ID.String() + ")"
		a.request(t, "GET", path, own, c.Scope.Team, 200)
		a.request(t, "GET", path, foreign, other, 404)
		a.requestBody(t, "POST", path+"/Delegrove.Cancel", own, c.Scope.Team, []byte("{}"), 204)
		a.request(t, "GET", path, nil, c.Scope.Team, 401)
	}
	if management != nil {
		management.verify(t, a, db, base.alice, base.bob, alice)
	} else {
		a.request(t, "GET", "/interactive/sessions/"+uuid.NewString()+"/executions/"+uuid.NewString()+"/replay", a.alice, base.alice.Team, 404)
	}

	a.logout(t, liveTeamCase{Scope: base.bob, Ref: workspace.Ref{ExecutionID: uuid.New()}})
}
