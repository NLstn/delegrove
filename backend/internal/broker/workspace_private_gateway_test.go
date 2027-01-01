package broker

// A private TLS passthrough candidate, not an installed ingress or production
// configuration. The actual verified Envoy executable is optional locally.
// It never sees the API's TLS key, HTTP headers or credentials.
import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

const privateGatewayEnvoyImage = "docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"

// Only the reserved fixture hostname and a private, numeric upstream are
// accepted. The fixed cluster has no DNS/service discovery, proxy protocol,
// forwarding headers, TLS termination, admin listener, or dynamic backend.
// The global connection cap also covers sockets awaiting SNI inspection.
func privateGatewayConfig(listenHost string, listenPort int, backend netip.AddrPort, max int) ([]byte, error) {
	if (listenHost != "127.0.0.1" && listenHost != "0.0.0.0") || listenPort < 1024 || listenPort > 65535 ||
		!backend.Addr().Is4() || (!backend.Addr().IsLoopback() && !backend.Addr().IsPrivate()) || backend.Port() == 0 || max < 2 || max > 32 {
		return nil, fmt.Errorf("invalid private fixture gateway endpoint or limit")
	}
	if listenHost == "127.0.0.1" && !backend.Addr().IsLoopback() ||
		listenHost == "0.0.0.0" && (backend.Addr().IsLoopback() || backend.Port() != 8080) {
		return nil, fmt.Errorf("private fixture gateway endpoint mismatch")
	}
	origin, err := url.Parse(installedPublicOrigin)
	if err != nil || origin.Hostname() != "delegrove.example.test" {
		return nil, fmt.Errorf("wrong reserved fixture origin")
	}
	// JSON is valid Envoy configuration and avoids ambiguous YAML scalar
	// quoting. All dynamic values are bounded and checked before rendering.
	type obj = map[string]any
	sock := func(host string, port int) obj {
		return obj{"socket_address": obj{"address": host, "port_value": port}}
	}
	return json.MarshalIndent(obj{
		"overload_manager": obj{
			"resource_monitors": []obj{{
				"name":         "envoy.resource_monitors.global_downstream_max_connections",
				"typed_config": obj{"@type": "type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig", "max_active_downstream_connections": max * 2},
			}},
		},
		"static_resources": obj{
			"listeners": []obj{{
				"name": "private_fixture_tls", "address": sock(listenHost, listenPort),
				"per_connection_buffer_limit_bytes": 32768,
				"listener_filters_timeout":          "5s", "continue_on_listener_filters_timeout": false,
				"listener_filters": []obj{{"name": "envoy.filters.listener.tls_inspector", "typed_config": obj{"@type": "type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector"}}},
				"filter_chains": []obj{{
					"filter_chain_match": obj{"transport_protocol": "tls", "server_names": []string{origin.Hostname()}},
					"filters": []obj{
						{"name": "envoy.filters.network.connection_limit", "typed_config": obj{"@type": "type.googleapis.com/envoy.extensions.filters.network.connection_limit.v3.ConnectionLimit", "stat_prefix": "fixture_connections", "max_connections": max}},
						{"name": "envoy.filters.network.tcp_proxy", "typed_config": obj{"@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy", "stat_prefix": "fixture_tls", "cluster": "fixture_api", "idle_timeout": "360s", "max_downstream_connection_duration": "1260s"}},
					},
				}},
			}},
			"clusters": []obj{{
				"name": "fixture_api", "type": "STATIC", "connect_timeout": "3s", "per_connection_buffer_limit_bytes": 32768,
				"load_assignment": obj{"cluster_name": "fixture_api", "endpoints": []obj{{"lb_endpoints": []obj{{"endpoint": obj{"address": sock(backend.Addr().String(), int(backend.Port()))}}}}}},
			}},
		},
	}, "", "  ")
}

func TestPrivateGatewayConfig(t *testing.T) {
	good := netip.MustParseAddrPort("10.96.0.18:8080")
	if raw, e := privateGatewayConfig("0.0.0.0", 8443, good, 16); e != nil || !json.Valid(raw) {
		t.Fatal("fixed private service configuration failed", e)
	}
	for _, addr := range []string{"8.8.8.8:8080", "127.0.0.1:8080", "10.96.0.18:9090", "[::1]:8080", "169.254.169.254:8080"} {
		if _, e := privateGatewayConfig("0.0.0.0", 8443, netip.MustParseAddrPort(addr), 16); e == nil {
			t.Fatal("unapproved fixture backend accepted")
		}
	}
	for _, host := range []string{"::", "192.168.10.1", "localhost"} {
		if _, e := privateGatewayConfig(host, 8443, good, 16); e == nil {
			t.Fatal("unapproved fixture listener accepted")
		}
	}
	if _, e := privateGatewayConfig("127.0.0.1", 8443, good, 16); e == nil {
		t.Fatal("local fixture accepted non-loopback backend")
	}
	for _, max := range []int{0, 1, 33} {
		if _, e := privateGatewayConfig("0.0.0.0", 8443, good, max); e == nil {
			t.Fatal("unbounded fixture limit accepted")
		}
	}
}

// Actual immutable Envoy binary, with synthetic loopback TLS and the same
// exact origin/dial mapping used by the installed Desktop fixture. Passing
// is a proof of this data-plane configuration only, not a Gateway API
// controller, Kubernetes policy enforcement or production source limits.
func TestPrivateGatewayEnvoyProcess(t *testing.T) {
	envoy := os.Getenv("DELEGROVE_TEST_ENVOY")
	if envoy == "" {
		t.Skip("requires separately verified Envoy 1.40.2 executable")
	}
	if !filepath.IsAbs(envoy) {
		t.Fatal("expected absolute verified Envoy executable path")
	}
	executable, e := os.Open(envoy)
	combinedMust(t, e)
	info, e := executable.Stat()
	combinedMust(t, e)
	if !info.Mode().IsRegular() || info.Size() != 106860504 {
		executable.Close()
		t.Fatal("wrong fixture executable size")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(executable, 106860505))
	executable.Close()
	combinedMust(t, e)
	if n != 106860504 || fmt.Sprintf("%x", h.Sum(nil)) != "1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc" {
		t.Fatal("wrong fixture executable digest")
	}
	bundle, roots := installedDesktopTLS(t)
	pair, err := tls.X509KeyPair(bundle["tls.crt"], bundle["tls.key"])
	combinedMust(t, err)
	clear(bundle["tls.key"])
	var calls atomic.Int32
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || r.Host != "delegrove.example.test" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	up.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	up.StartTLS()
	defer up.Close()
	backend := netip.MustParseAddrPort(up.Listener.Addr().String())
	listen, e := net.Listen("tcp4", "127.0.0.1:0")
	combinedMust(t, e)
	port := listen.Addr().(*net.TCPAddr).Port
	combinedMust(t, listen.Close())
	raw, e := privateGatewayConfig("127.0.0.1", port, backend, 4)
	combinedMust(t, e)
	config := filepath.Join(t.TempDir(), "gateway.json")
	combinedMust(t, os.WriteFile(config, raw, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Dir(config), "TMPDIR=" + filepath.Dir(config)}
	validate := exec.CommandContext(ctx, envoy, "--mode", "validate", "-c", config)
	validate.Env = env
	if output, e := validate.CombinedOutput(); e != nil {
		t.Fatalf("actual Envoy rejected fixture config: %v: %.1024s", e, output)
	}
	cmd := exec.CommandContext(ctx, envoy, "-c", config, "--concurrency", "1", "--disable-hot-restart", "--log-level", "error")
	cmd.Env = env
	combinedMust(t, cmd.Start())
	defer func() { cancel(); _ = cmd.Wait() }()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for deadline := time.Now().Add(5 * time.Second); ; {
		conn, e := net.DialTimeout("tcp4", addr, 200*time.Millisecond)
		if e == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("private Envoy listener not ready")
		}
		time.Sleep(25 * time.Millisecond)
	}
	connect := func(name string, certs *x509.CertPool) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{ServerName: name, RootCAs: certs, MinVersion: tls.VersionTLS12})
	}
	transport := installedDesktopTransport(t, "http://"+addr, roots)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	check := func() {
		r, e := client.Get(installedPublicOrigin + "/healthz")
		combinedMust(t, e)
		defer r.Body.Close()
		if r.StatusCode != 204 || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !r.TLS.PeerCertificates[0].Equal(mustParseFixtureCert(t, pair.Certificate[0])) {
			t.Fatal("expected backend certificate and exact TLS HTTP response")
		}
		transport.CloseIdleConnections()
	}
	check()
	for _, name := range []string{"wrong.example.test", ""} {
		if c, e := connect(name, roots); !privateGatewayPeerClosed(e) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("unexpected SNI rejection result: %T: %v", e, e)
		}
	}
	if c, e := connect("delegrove.example.test", x509.NewCertPool()); e == nil {
		c.Close()
		t.Fatal("backend certificate accepted without the pinned CA")
	} else {
		var certErr *tls.CertificateVerificationError
		if !errors.As(e, &certErr) {
			t.Fatalf("untrusted CA did not reach certificate verification: %T: %v", e, e)
		}
	}
	plain, e := net.DialTimeout("tcp", addr, 2*time.Second)
	combinedMust(t, e)
	_ = plain.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = plain.Write([]byte("GET /healthz HTTP/1.1\r\nHost: delegrove.example.test\r\nX-Forwarded-Proto: https\r\n\r\n"))
	var one [1]byte
	if n, e := plain.Read(one[:]); !privateGatewayPeerClosed(e) || n != 0 {
		t.Fatalf("plaintext was not positively rejected: %T: %v", e, e)
	}
	plain.Close()
	if calls.Load() != 1 {
		t.Fatal("unexpected requests reached TLS backend")
	}
	// A bounded aggregate connection cap is not a per-source rate limit.
	// Keep four genuine established TLS connections open, reject the fifth,
	// then observe a fresh successful exact TLS request after closing them.
	holdStart := time.Now()
	held := make([]*tls.Conn, 0, 4)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 4; i++ {
		c, e := connect("delegrove.example.test", roots)
		combinedMust(t, e)
		held = append(held, c)
	}
	if c, e := connect("delegrove.example.test", roots); !privateGatewayPeerClosed(e) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("gateway did not reject a fifth simultaneous matching TLS connection: %T: %v", e, e)
	}
	requirePrivateGatewayHeldReady(t, held, holdStart, "/healthz")
	for _, c := range held {
		_ = c.Close()
	}
	held = nil
	// Give asynchronous close handling a bounded moment before checking
	// positive capacity recovery, never retry the rejected socket itself.
	time.Sleep(100 * time.Millisecond)
	check()
	t.Log("Actual Envoy passthrough: pinned backend certificate, exact SNI, plaintext rejection, aggregate connection cap and reacquisition verified")
}

func mustParseFixtureCert(t *testing.T, raw []byte) *x509.Certificate {
	t.Helper()
	cert, e := x509.ParseCertificate(raw)
	combinedMust(t, e)
	return cert
}
