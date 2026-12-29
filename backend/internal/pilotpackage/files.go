// Package pilotpackage stages an explicitly selected, operator-provisioned
// Kubernetes Secret into a private, process-owned memory volume. It is not a
// credential store or a provisioner and performs no network or Kubernetes I/O.
package pilotpackage

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
)

const (
	Input          = "/package-input"
	Parent         = "/package-runtime"
	Files          = Parent + "/files"
	Config         = Files + "/config.json"
	CatalogInput   = "/package-catalog"
	Catalog        = Files + "/catalog"
	Observations   = "/package-observations/host-observations.jsonl"
	TransferParent = "/package-transfer/private"
	ReadyFile      = "/package-ready/worker.ready"
	maxBundle      = 2 << 20
)

var invalid = errors.New("invalid private pilot package input")
var filename = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var catalogName = regexp.MustCompile(`^(instruction|skill)-[a-f0-9]{64}\.md$`)

// Bundle pins a single projected Secret generation. Kubernetes writes keys
// under a timestamped directory and atomically swaps ..data. Read the typed
// config and all selected bytes through one descriptor, never mix generations.
// A deleted old generation simply causes preparation to fail closed.
type Bundle struct{ root *os.Root }

func OpenBundle(source string) (*Bundle, error) {
	root, e := os.OpenRoot(source)
	if e != nil {
		return nil, invalid
	}
	if _, e = root.Lstat("..data"); os.IsNotExist(e) {
		return &Bundle{root}, nil
	} else if e != nil {
		root.Close()
		return nil, invalid
	}
	generation, e := root.Readlink("..data")
	if e != nil || filepath.Base(generation) != generation || !strings.HasPrefix(generation, "..") || generation == ".." || generation == "..data" {
		root.Close()
		return nil, invalid
	}
	pinned, e := root.OpenRoot(generation)
	root.Close()
	if e != nil {
		return nil, invalid
	}
	return &Bundle{pinned}, nil
}
func (b *Bundle) Close() error                { return b.root.Close() }
func (b *Bundle) ReadConfig() ([]byte, error) { return read(b.root, "config.json", 64<<10) }

func read(root *os.Root, name string, limit int64) ([]byte, error) {
	if !filename.MatchString(name) {
		return nil, invalid
	}
	st, e := root.Stat(name)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > limit {
		return nil, invalid
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !opened.Mode().IsRegular() || !os.SameFile(st, opened) {
		return nil, invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(b) == 0 || int64(len(b)) > limit {
		clear(b)
		return nil, invalid
	}
	return b, nil
}

// Stage copies only the named, absolute runtime-file paths from the typed
// reviewed config. The optional text catalog is independent of the Secret
// bundle and contains only digest-named Markdown. A single rename publishes
// the complete owner-only directory; unknown input keys are not copied.
func (b *Bundle) Stage(parent, catalogSource string, raw []byte, paths []string) error {
	if len(raw) == 0 || len(raw) > 64<<10 || len(paths) == 0 || len(paths) > 32 {
		return invalid
	}
	root := b.root
	var e error
	final := filepath.Join(parent, "files")
	if _, e = os.Lstat(final); !os.IsNotExist(e) {
		return invalid
	}
	stage, e := os.MkdirTemp(parent, ".package-")
	if e != nil {
		return invalid
	}
	defer os.RemoveAll(stage)
	if e = os.Chmod(stage, 0700); e != nil {
		return invalid
	}
	total := len(raw)
	seen := map[string]bool{"config.json": true, "catalog": true}
	for _, path := range paths {
		name := filepath.Base(path)
		if filepath.Dir(path) != final || filepath.Clean(path) != path || !filename.MatchString(name) || seen[name] {
			return invalid
		}
		seen[name] = true
		b, e := read(root, name, 1<<20)
		if e != nil {
			return invalid
		}
		total += len(b)
		if total > maxBundle {
			clear(b)
			return invalid
		}
		e = os.WriteFile(filepath.Join(stage, name), b, 0400)
		clear(b)
		if e != nil {
			return invalid
		}
	}
	if catalogSource != "" {
		catalog, e := OpenBundle(catalogSource)
		if e != nil {
			return invalid
		}
		defer catalog.Close()
		cr := catalog.root
		list, e := fs.ReadDir(cr.FS(), ".")
		if e != nil {
			return invalid
		}
		dir := filepath.Join(stage, "catalog")
		if e = os.Mkdir(dir, 0700); e != nil {
			return invalid
		}
		count := 0
		for _, entry := range list {
			name := entry.Name()
			if !catalogName.MatchString(name) {
				return invalid
			}
			count++
			if count > 128 {
				return invalid
			}
			b, e := read(cr, name, 16<<10)
			if e != nil {
				return invalid
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(b))
			total += len(b)
			if !strings.HasSuffix(name, "-"+digest+".md") || total > maxBundle {
				clear(b)
				return invalid
			}
			e = os.WriteFile(filepath.Join(dir, name), b, 0400)
			clear(b)
			if e != nil {
				return invalid
			}
		}
	}
	if e = os.WriteFile(filepath.Join(stage, "config.json"), raw, 0400); e != nil {
		return invalid
	}
	// The destination volume is private to this init and its trusted runtime;
	// never overwrite an old key/config directory during an init retry.
	if _, e = os.Lstat(final); !os.IsNotExist(e) {
		return invalid
	}
	if e = os.Rename(stage, final); e != nil {
		return invalid
	}
	return nil
}

// The packaged pilot intentionally has only the independently protected
// artifact and inference gateways. Arbitrary mirror routes require review.
func ValidateRoutes(p kube.Policy, gatewayNamespace string) error {
	if gatewayNamespace == "" || len(p.Routes) != 2 || p.Validate() != nil {
		return invalid
	}
	seen := map[string]bool{}
	for _, r := range p.Routes {
		if r.Namespace != gatewayNamespace || (r.Name != "artifact" && r.Name != "broker") {
			return invalid
		}
		seen[r.Name] = true
	}
	if !seen["artifact"] || !seen["broker"] {
		return invalid
	}
	return nil
}

// Both trusted verifiers must independently reach the exact allow and deny
// canaries. The chart may not quietly omit one or add unrelated destinations.
func ValidateVerificationEndpoints(allow, deny []string, reviewed string) error {
	if len(allow) == 0 || len(deny) == 0 || len(allow)+len(deny) > 32 {
		return invalid
	}
	valid := func(v string) bool {
		host, port, e := net.SplitHostPort(v)
		if e != nil {
			return false
		}
		ip := net.ParseIP(host)
		n, e := strconv.Atoi(port)
		return e == nil && n > 0 && n <= 65535 && ip != nil && ip.To4() != nil && ip.IsPrivate() && v == net.JoinHostPort(ip.String(), strconv.Itoa(n))
	}
	expected := map[string]bool{}
	for _, v := range strings.Split(reviewed, ",") {
		if !valid(v) || expected[v] {
			return invalid
		}
		expected[v] = true
	}
	if len(expected) != len(allow)+len(deny) {
		return invalid
	}
	for _, v := range append(append([]string(nil), allow...), deny...) {
		if !valid(v) || !expected[v] {
			return invalid
		}
		delete(expected, v)
	}
	if len(expected) != 0 {
		return invalid
	}
	return nil
}
