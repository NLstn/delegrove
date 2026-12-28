// opencode-fixture runs one fixed synthetic tool round trip. It accepts no
// repository, user prompt, arbitrary shell command or reusable credential.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/runner"
)

const binary = "/usr/local/bin/opencode"
const work = "/workspace"
const marker = "DELEGROVE_SYNTHETIC_MARKER"

type endpoints []string

func (e *endpoints) String() string { return strings.Join(*e, ",") }
func (e *endpoints) Set(s string) error {
	host, _, err := net.SplitHostPort(s)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsPrivate() || len(*e) >= 8 {
		return errors.New("invalid fixture canary")
	}
	*e = append(*e, s)
	return nil
}
func main() {
	var deny endpoints
	model := flag.String("model", "", "approved fixture model")
	jira := flag.Bool("jira-fixture", false, "run the fixed synthetic Jira tool fixture")
	flag.Var(&deny, "deny", "private denied fixture endpoint")
	flag.Parse()
	if flag.NArg() != 0 || len(deny) < 2 || run(*model, deny, *jira) != nil {
		fmt.Fprintln(os.Stderr, "Synthetic OpenCode fixture failed.")
		os.Exit(1)
	}
	fmt.Println("Synthetic OpenCode fixture completed: real read tool, provider denial and network canaries passed.")
}
func run(model string, deny []string, jira bool) error {
	for _, path := range []string{"/run/bridge/workload-key.pem", "/run/bridge/broker-ticket", "/run/local/local-capability", "/var/run/secrets/kubernetes.io/serviceaccount/token"} {
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			return errors.New("unexpected credential mount")
		}
	}
	local := os.Getenv("DELEGROVE_INFERENCE_TOKEN")
	if local == "" {
		return errors.New("missing local capability")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	ready := false
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:8081/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+local)
		res, e := client.Do(req)
		if e == nil {
			data, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
			res.Body.Close()
			if res.StatusCode == 200 && bytes.Contains(data, []byte(`"id":"`+model+`"`)) {
				ready = true
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if !ready {
		return errors.New("bridge not ready")
	}
	fmt.Println("Synthetic bridge models ready.")
	for _, ep := range deny {
		d := net.Dialer{Timeout: 2 * time.Second}
		c, e := d.DialContext(ctx, "tcp", ep)
		if e == nil {
			c.Close()
			return errors.New("denied canary reachable")
		}
	}
	fmt.Println("Synthetic denied network canaries passed.")
	home := filepath.Join(work, "home")
	if e := os.MkdirAll(home, 0700); e != nil {
		return e
	}
	if e := os.WriteFile(filepath.Join(work, "marker.txt"), []byte(marker+"\n"), 0600); e != nil {
		return e
	}
	raw, e := runner.RenderOpenCodeInferenceConfig(model, "http://127.0.0.1:8081")
	if jira {
		raw, e = runner.RenderOpenCodeJiraFixtureConfig(model, "http://127.0.0.1:8081")
	}
	if e != nil {
		return e
	}
	config := filepath.Join(work, "opencode.json")
	if e = os.WriteFile(config, raw, 0600); e != nil {
		return e
	}
	env := []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "TMPDIR=/tmp", "XDG_CONFIG_HOME=" + filepath.Join(home, "config"), "XDG_DATA_HOME=" + filepath.Join(home, "data"), "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "OPENCODE_CONFIG=" + config, "OPENCODE_DISABLE_AUTOUPDATE=true", "OPENCODE_DISABLE_MODELS_FETCH=true", "OPENCODE_DISABLE_DEFAULT_PLUGINS=true", "DELEGROVE_INFERENCE_TOKEN=" + local, "CI=true"}
	command := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = env
		cmd.Dir = work
		buf := &boundedOutput{}
		cmd.Stdout = buf
		cmd.Stderr = buf
		e := cmd.Run()
		if buf.overflow {
			return nil, errors.New("fixture output too large")
		}
		return buf.Bytes(), e
	}
	out, e := command("--version")
	if e != nil || !strings.Contains(string(out), "2.2.0") {
		return errors.New("unexpected CLI version")
	}
	out, _ = command("run", "--standalone", "--model", "openai/gpt-4o-mini", "--format", "json", "Synthetic denied-provider check")
	if !bytes.Contains(out, []byte("provider.no-route")) || bytes.Contains(out, []byte(`"type":"text"`)) {
		return errors.New("provider policy did not reject direct provider")
	}
	fmt.Println("Synthetic provider denial passed.")
	out, e = command("run", "--standalone", "--auto", "--model", "delegrove/"+model, "--format", "json", "Read synthetic marker.txt using the read tool, then report it.")
	if e != nil || !bytes.Contains(out, []byte(marker)) || !bytes.Contains(out, []byte("Synthetic tool result verified.")) || bytes.Contains(out, []byte(local)) {
		return errors.New("synthetic tool round trip failed")
	}
	if jira {
		address, readyEnv, stop, e := runner.StartReadyJiraFixture(ctx, binary, work, env)
		if e != nil {
			return errors.New("synthetic Jira catalog readiness failed")
		}
		defer stop()
		fmt.Println("Synthetic Jira catalog ready.")
		env = readyEnv
		out, e = command("run", "--server", address, "--auto", "--model", "delegrove/"+model, "--format", "json", "Read synthetic Jira issue ALPHA-42 using the approved tool, then report it.")
		if e != nil || !bytes.Contains(out, []byte("DELEGROVE_JIRA_SYNTHETIC")) || !bytes.Contains(out, []byte("Synthetic Jira tool result verified.")) || bytes.Contains(out, []byte(local)) {
			return errors.New("synthetic Jira tool round trip failed")
		}
		fmt.Println("Synthetic Jira fixture passed.")
	}
	return nil
}

type boundedOutput struct {
	bytes.Buffer
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 4<<20 {
		b.overflow = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
