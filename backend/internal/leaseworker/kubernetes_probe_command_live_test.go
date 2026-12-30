package leaseworker

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// This helper is called only by the live, hosted disposable fixture. It
// exercises the actual worker executable, independently restricted DB role
// and generated narrow Kubernetes controller credential. The workload has
// access to none of these. No production installation is used.
func testLiveWorkerCommand(t *testing.T, ctx context.Context, f fixture, dsn, binding, contextName string) {
	t.Helper()
	cluster := strings.TrimPrefix(contextName, "kind-")
	node, dbHost := os.Getenv("DELEGROVE_TEST_LIVE_WORKER_NODE"), os.Getenv("DELEGROVE_TEST_LIVE_WORKER_PG_HOST")
	if node != cluster+"-control-plane" || dbHost != cluster+"-postgres" {
		t.Fatal("unexpected disposable controller or database alias")
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	if !regexp.MustCompile(`^test_lease_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("expected disposable schema")
	}
	role := "probe_role_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := strings.ReplaceAll(uuid.NewString(), "-", "")
	if err = f.db.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'").Error; err != nil {
		t.Fatal("fixture role creation failed")
	}
	defer func() {
		if err := f.db.Exec("DROP OWNED BY " + role).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Exec("DROP ROLE " + role).Error; err != nil {
			t.Error(err)
		}
	}()
	for _, grant := range []string{
		"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT (id,owner_id,team_id,status,runner_mode,execution_adapter,execution_binding,created_at,runner_size,runner_size_revision,runner_weight_milli,cpu_milli,memory_mib,scratch_mib,processes,queue_reason), UPDATE (status,updated_at,runner_size,runner_size_revision,runner_weight_milli,cpu_milli,memory_mib,scratch_mib,processes,queue_reason) ON sessions TO " + role,
		"GRANT SELECT, UPDATE (status,started_at,finished_at,updated_at) ON executions TO " + role,
		"GRANT INSERT, SELECT (id) ON session_events TO " + role,
		"GRANT INSERT, SELECT (execution_id) ON execution_usage TO " + role,
		"GRANT SELECT, INSERT, UPDATE (holder_id,fence,phase,expires_at,result,output_count,work_started_at,end_reason) ON worker_leases TO " + role,
		"GRANT SELECT, INSERT, UPDATE ON scheduling_cursors TO " + role,
		"GRANT SELECT, INSERT, UPDATE (create_requested_at,pod_uid,bound_at,activation_requested_at,activated_at,terminal_observed_at,terminal_digest,container_id,container_started_at,container_finished_at,container_phase,container_reason,container_exit_code,container_node,measured_cpu_usec,peak_memory_bytes,usage_observed_at,cleanup_confirmed_at) ON external_workloads TO " + role,
		"GRANT SELECT ON platform_quota, team_quota, user_quota, member_quota TO " + role,
		"GRANT SELECT (id,suspended) ON users TO " + role,
		"GRANT SELECT ON memberships TO " + role,
		"GRANT SELECT (id,revision), UPDATE (revision) ON access_policies TO " + role,
	} {
		if err = f.db.Exec(grant).Error; err != nil {
			t.Fatal(err)
		}
	}
	parsed.User = url.UserPassword(role, password)
	restricted, err := gorm.Open(postgres.Open(parsed.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("restricted fixture role cannot connect")
	}
	pool, err := restricted.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var value string
	for _, query := range []string{"SELECT prompt FROM sessions LIMIT 1", "SELECT secret_ref FROM credentials LIMIT 1", "SELECT payload FROM environment_revisions LIMIT 1", "SELECT payload FROM session_environments LIMIT 1", "SELECT token_digest FROM browser_sessions LIMIT 1"} {
		if err = restricted.Raw(query).Scan(&value).Error; err == nil {
			t.Fatal("restricted role has forbidden private read")
		}
	}
	for _, table := range []string{"connections", "vault_generations", "connection_grants", "inference_tickets", "inference_attempts", "inference_usages", "mcp_budgets", "execution_artifacts", "interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "workspace_resume_plan_pins", "workspace_resume_admissions", "interactive_workspace_checkpoints", "interactive_workspace_checkpoint_proofs", "interactive_suspend_stop_proofs", "interactive_finishes", "interactive_finish_proofs", "source_stage_receipts", "execution_workspaces", "workspace_phases", "workspace_capability_grants"} {
		if err = restricted.Raw("SELECT 1 FROM " + table + " LIMIT 1").Scan(&value).Error; err == nil {
			t.Fatal("restricted worker role can read private broker table")
		}
		if err = restricted.Exec("DELETE FROM " + table + " WHERE FALSE").Error; err == nil {
			t.Fatal("restricted worker role can mutate private broker table")
		}
	}
	if err = restricted.Exec("UPDATE sessions SET execution_binding = '' WHERE FALSE").Error; err == nil {
		t.Fatal("restricted role can change binding")
	}
	if err = restricted.Exec("UPDATE worker_leases SET binding = '' WHERE FALSE").Error; err == nil {
		t.Fatal("restricted role can rewrite lease binding")
	}
	if err = restricted.Exec("UPDATE external_workloads SET binding = '' WHERE FALSE").Error; err == nil {
		t.Fatal("restricted role can rewrite receipt binding")
	}
	if err = restricted.Exec("DELETE FROM execution_usage WHERE FALSE").Error; err == nil {
		t.Fatal("restricted role can erase usage receipts")
	}
	if err = restricted.Exec("DELETE FROM external_workloads WHERE FALSE").Error; err == nil {
		t.Fatal("restricted role can erase receipts")
	}
	parsed.Host = net.JoinHostPort(dbHost, "5432")

	// Queue via the same trusted API factory the server command uses.
	session, execution := f.queueBoundProbe(t, "actual executable with restricted credentials", binding)
	logFile, err := os.CreateTemp("", "delegrove-probe-worker-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(logFile.Name())
	defer logFile.Close()
	pidFile := "/tmp/delegrove-fixture-worker-" + strings.ReplaceAll(execution.ID.String(), "-", "") + ".pid"
	cmd := exec.CommandContext(ctx, "docker", "exec", "-e", "WORKER_DATABASE_URL", "-e", "RUNNER_MODE=kubernetes-probe",
		"-e", "SANDBOX_BINDING="+binding, "-e", "SANDBOX_CONFIRM_DISPOSABLE=1", "-e", "SANDBOX_POLICY_PATH=/tmp/delegrove-fixture-policy.json",
		"-e", "SANDBOX_KUBECONFIG=/tmp/delegrove-worker-kubeconfig", "-e", "SANDBOX_CONTEXT="+contextName,
		"-e", "SANDBOX_ALLOW_CANARIES="+os.Getenv("DELEGROVE_TEST_LIVE_WORKER_ALLOW"), "-e", "SANDBOX_DENY_CANARIES="+os.Getenv("DELEGROVE_TEST_LIVE_WORKER_DENY"),
		"-e", "SANDBOX_HOST_LIMIT_OBSERVATIONS=/var/lib/delegrove-host-evidence/observations.jsonl", "-e", "SANDBOX_USAGE_OBSERVATIONS=/var/lib/delegrove-host-evidence/usage.jsonl", node,
		"sh", "-ec", `umask 077; echo $$ > "$1"; exec /usr/local/bin/delegrove-fixture-worker`, "fixture", pidFile)
	// Pass the generated fixture-only password by environment, not argument.
	cmd.Env = append(os.Environ(), "WORKER_DATABASE_URL="+parsed.String())
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	joined := false
	readLog := func() string { raw, _ := os.ReadFile(logFile.Name()); return string(raw) }
	stop := func() {
		if joined {
			return
		}
		// Kill only the exact disposable executable recorded by its wrapper.
		stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		stopCmd := exec.CommandContext(stopCtx, "docker", "exec", node, "sh", "-ec", `if test -f "$1"; then p="$(cat "$1")"; case "$p" in (*[!0-9]*|"") exit 1;; esac; if test "$(readlink "/proc/$p/exe" 2>/dev/null || true)" = /usr/local/bin/delegrove-fixture-worker; then kill -TERM "$p"; fi; rm -f -- "$1"; fi`, "fixture", pidFile)
		if output, err := stopCmd.CombinedOutput(); err != nil {
			t.Errorf("synthetic worker stop: %v %s", err, output)
		}
		select {
		case err := <-done:
			joined = true
			if err != nil {
				t.Errorf("synthetic worker exit: %v", err)
			}
		case <-stopCtx.Done():
			t.Error("synthetic worker did not exit after signal")
			_ = cmd.Process.Kill()
		}
	}
	defer stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	timer := time.NewTimer(165 * time.Second)
	defer timer.Stop()
	for {
		select {
		case err := <-done:
			joined = true
			t.Fatalf("actual synthetic worker exited early: %v\n%s", err, readLog())
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-timer.C:
			t.Fatalf("actual worker did not complete queued fixture\n%s", readLog())
		case <-tick.C:
			var current model.Session
			if err = f.db.Take(&current, "id = ?", session.ID).Error; err != nil {
				t.Fatal(err)
			}
			if current.Status == model.Failed || current.Status == model.Cancelled {
				t.Fatalf("fixture unexpectedly %s\n%s", current.Status, readLog())
			}
			if current.Status != model.Succeeded {
				continue
			}
			assertStatus(t, f.db, session.ID, execution.ID, model.Succeeded)
			var receipt model.ExternalWorkload
			if err = f.db.Take(&receipt, "execution_id = ?", execution.ID).Error; err != nil || receipt.Binding != binding || receipt.CleanupConfirmedAt == nil || receipt.ContainerPhase != "Succeeded" || receipt.ContainerExitCode != 0 {
				t.Fatal("missing actual restricted-worker receipt", err)
			}
			if _, err = persistedTerminal(&receipt); err != nil {
				t.Fatal(err)
			}
			logs := readLog()
			if !strings.Contains(logs, "installation binding: "+binding) || !strings.Contains(logs, "Verified disposable synthetic Kubernetes worker started") {
				t.Fatal("worker never proved live verification")
			}
			var usage model.ExecutionUsage
			if err = f.db.Take(&usage, "execution_id = ?", execution.ID).Error; err != nil || usage.AllocatedMicros == nil || usage.ReservedAt == nil {
				t.Fatal("missing actual usage receipt", err)
			}
			t.Logf("Actual worker usage receipt: allocated %d microseconds, CPU observed=%t, memory peak observed=%t", *usage.AllocatedMicros, usage.MeasuredCPUUsec != nil, usage.PeakMemoryBytes != nil)
			stop()
			t.Log(fmt.Sprintf("Actual separately provisioned worker completed execution %s, Pod UID %s, verified binding and restricted role, durable cleanup.", execution.ID, receipt.PodUID))
			return
		}
	}
}
