package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestIntegratedDockerEnvCleanupReportsRemovalFailure(t *testing.T) {
	path, cleanup, err := writeDockerEnvFile(map[string]string{"SYNTHETIC": "test-value"})
	if err != nil {
		t.Fatal(err)
	}
	integrationForceEnvRemovalFailure(t, path)
	err = cleanup()
	if err == nil || !strings.Contains(err.Error(), "remove sandbox env file") {
		t.Fatalf("cleanup failure was hidden: %v", err)
	}
	var cause *os.PathError
	if strings.Contains(err.Error(), path) || !errors.As(err, &cause) || cause.Path != path {
		t.Fatalf("cleanup error disclosed its private filename or lost its cause: %v", err)
	}
}

func TestIntegratedDockerEnvCleanupAllowsAlreadyAbsentFile(t *testing.T) {
	path, cleanup, err := writeDockerEnvFile(map[string]string{"SYNTHETIC": "test-value"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatalf("already absent env file is not cleanup failure: %v", err)
	}
}

func TestIntegratedSandboxCleanupPreservesBothErrors(t *testing.T) {
	firstErr, secondErr := errors.New("first cleanup"), errors.New("second cleanup")
	var order []string
	err := joinCleanup(func() error {
		order = append(order, "first")
		return firstErr
	}, func() error {
		order = append(order, "second")
		return secondErr
	})()
	if !errors.Is(err, firstErr) || !errors.Is(err, secondErr) || !slices.Equal(order, []string{"second", "first"}) {
		t.Fatalf("cleanup lost an error or skipped an action: err=%v order=%v", err, order)
	}
}

func TestIntegratedDockerRuntimeReportsEnvCleanupFailureAfterSuccess(t *testing.T) {
	calls := 0
	runtime := DockerSandboxRuntime{Runner: integrationCleanupDockerRunner(func(args []string) ([]byte, []byte, error) {
		calls++
		integrationForceEnvRemovalFailure(t, integrationCleanupEnvPath(t, args))
		return []byte("synthetic output"), nil, nil
	})}
	result, err := runtime.Run(context.Background(), SandboxRunRequest{
		Image: "synthetic-image", Workspace: t.TempDir(), Env: map[string]string{"SYNTHETIC": "test-value"},
	})
	if err == nil || !strings.Contains(err.Error(), "remove sandbox env file") || calls != 1 {
		t.Fatalf("runtime hid cleanup failure or retried: err=%v calls=%d", err, calls)
	}
	if string(result.Stdout) != "synthetic output" {
		t.Fatalf("cleanup reporting discarded command output: %q", result.Stdout)
	}
}

func TestIntegratedDockerRuntimePreservesPrimaryErrorWhenEnvCleanupFails(t *testing.T) {
	primary := errors.New("synthetic command failure")
	runtime := DockerSandboxRuntime{Runner: integrationCleanupDockerRunner(func(args []string) ([]byte, []byte, error) {
		integrationForceEnvRemovalFailure(t, integrationCleanupEnvPath(t, args))
		return nil, nil, primary
	})}
	_, err := runtime.Run(context.Background(), SandboxRunRequest{
		Image: "synthetic-image", Workspace: t.TempDir(), Env: map[string]string{"SYNTHETIC": "test-value"},
	})
	if !errors.Is(err, primary) || !strings.Contains(err.Error(), "remove sandbox env file") {
		t.Fatalf("primary or cleanup failure was discarded: %v", err)
	}
}

func TestIntegratedProbeDropsExecutorsWhenEnvCleanupFails(t *testing.T) {
	opts := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
	opts.ConformanceWorkspace = t.TempDir()
	var path string
	runner := &integratedProbeRunner{run: func(_ string, args []string) (RuntimeCommandResult, error) {
		path = integrationCleanupEnvPath(t, args)
		integrationForceEnvRemovalFailure(t, path)
		return RuntimeCommandResult{Stdout: []byte(validRuntimeEvidenceJSON())}, nil
	}}
	report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(context.Background())
	if report.Status != core.RuntimeBackendDegraded || len(report.Executors) != 0 || len(report.ExecutorProviders) != 0 || report.Evidence.Cleanup {
		t.Fatalf("failed env cleanup advertised supported executors: %+v", report)
	}
	if !strings.Contains(report.Reason, "cleanup failed") || strings.Contains(report.Reason, path) || strings.Contains(report.Reason, "test-value") {
		t.Fatalf("cleanup reason missing or contains private detail: %q", report.Reason)
	}
}

func TestIntegratedProbePreservesFailureWhenEnvCleanupAlsoFails(t *testing.T) {
	opts := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
	opts.ConformanceWorkspace = t.TempDir()
	runner := &integratedProbeRunner{run: func(_ string, args []string) (RuntimeCommandResult, error) {
		integrationForceEnvRemovalFailure(t, integrationCleanupEnvPath(t, args))
		return RuntimeCommandResult{}, errors.New("synthetic runtime failure")
	}}
	report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(context.Background())
	if report.Status != core.RuntimeBackendDegraded || len(report.Executors) != 0 || len(report.ExecutorProviders) != 0 ||
		!strings.Contains(report.Reason, "probe failed") || !strings.Contains(report.Reason, "cleanup failed") || runner.conformanceCalls != 1 {
		t.Fatalf("probe lost a failure or retried: %+v calls=%d", report, runner.conformanceCalls)
	}
}

func TestIntegratedSandboxPreparationReturnsClosedCleanupAfterError(t *testing.T) {
	workspace, envDir := t.TempDir(), t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, envDir)
	}
	_, cleanup, err := (DockerSandboxRuntime{}).prepareRun(SandboxRunRequest{
		Image: "synthetic-image", Workspace: workspace, Env: map[string]string{"SYNTHETIC": "test-value"},
		CommandOverridesEntrypoint: true, RunAsRoot: true,
	})
	if err == nil {
		t.Fatal("invalid explicit command was accepted")
	}
	entries, err := os.ReadDir(envDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed preparation left env residue: entries=%v err=%v", entries, err)
	}
	original, err := os.Stat(workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(workspace, original.Mode().Perm()); err != nil {
			t.Errorf("restore owned mode canary: %v", err)
		}
	})
	if err := os.Chmod(workspace, original.Mode().Perm()^0o200); err != nil {
		t.Fatal(err)
	}
	canary, err := os.Stat(workspace)
	if err != nil {
		t.Fatal(err)
	}
	if canary.Mode().Perm() == original.Mode().Perm() {
		t.Skip("platform cannot represent the owned permission-restoration canary")
	}
	if err := cleanup(); err != nil {
		t.Fatalf("failed preparation returned an active cleanup: %v", err)
	}
	after, err := os.Stat(workspace)
	if err != nil || after.Mode().Perm() != canary.Mode().Perm() {
		t.Fatalf("returned cleanup replayed workspace restoration: info=%v err=%v", after, err)
	}
}

// These fakes execute the real preparation/cleanup code, never a container CLI.
type integratedCommandRunner struct {
	run          func([]string) ([]byte, []byte, error)
	scope        []string
	name, owner  string
	calls        [][]string
	removed      int
	wrongOwner   bool
	execDeadline time.Time
}

func integrationCleanupDockerRunner(run func([]string) ([]byte, []byte, error)) *integratedCommandRunner {
	return &integratedCommandRunner{run: run}
}

func (r *integratedCommandRunner) CombinedOutput(ctx context.Context, _ []byte, _ string, args ...string) ([]byte, []byte, error) {
	r.calls = append(r.calls, slices.Clone(args))
	if len(args) <= len(r.scope) || !slices.Equal(args[:len(r.scope)], r.scope) {
		return nil, nil, errors.New("unexpected synthetic runtime scope")
	}
	command := args[len(r.scope):]
	switch command[0] {
	case "run":
		r.name = integrationArgValue(args, "--name")
		r.owner = strings.TrimPrefix(integrationArgValue(args, "--label"), sandboxOwnerLabel+"=")
		r.execDeadline, _ = ctx.Deadline()
		return r.run(args)
	case "inspect":
		if command[len(command)-1] != r.name || r.name == "" || r.owner == "" {
			return nil, nil, errors.New("unexpected synthetic ownership inspection")
		}
		owner := r.owner
		if r.wrongOwner {
			owner = "unmatched-owner"
		}
		return []byte(fmt.Sprintf("{\"id\":%q,\"owner\":%q}", strings.Repeat("a", 64), owner)), nil, nil
	case "rm":
		if !slices.Equal(command, []string{"rm", "-f", strings.Repeat("a", 64)}) {
			return nil, nil, errors.New("cleanup used an unverified container identity")
		}
		r.removed++
		return nil, nil, nil
	default:
		return nil, nil, errors.New("unexpected synthetic runtime operation")
	}
}

type integratedProbeRunner struct {
	run              func(string, []string) (RuntimeCommandResult, error)
	scope            []string
	conformanceCalls int
	command          *integratedCommandRunner
	tools            []string
}

func (*integratedProbeRunner) LookPath(name string) (string, error) { return name, nil }

func (r *integratedProbeRunner) Run(ctx context.Context, name string, args ...string) (RuntimeCommandResult, error) {
	r.tools = append(r.tools, name)
	if len(args) > 0 && args[0] == "version" {
		return RuntimeCommandResult{Stdout: []byte("5.0.0")}, nil
	}
	if r.command == nil {
		r.command = &integratedCommandRunner{scope: r.scope, run: func(args []string) ([]byte, []byte, error) {
			r.conformanceCalls++
			result, err := r.run(name, args)
			return result.Stdout, result.Stderr, err
		}}
	}
	out, stderr, err := r.command.CombinedOutput(ctx, nil, name, args...)
	return RuntimeCommandResult{Stdout: out, Stderr: stderr}, err
}

func integrationArgValue(args []string, key string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			return args[i+1]
		}
	}
	return ""
}

func integrationCleanupEnvPath(t *testing.T, args []string) string {
	t.Helper()
	i := slices.Index(args, "--env-file")
	if i < 0 || i+1 >= len(args) {
		t.Fatalf("missing env file argument: %q", args)
	}
	return args[i+1]
}

func integrationForceEnvRemovalFailure(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(path); err != nil {
			t.Errorf("remove owned synthetic failure fixture: %v", err)
		}
	})
	if err := os.WriteFile(filepath.Join(path, "owned-synthetic-fixture"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIntegratedProbeSharesProtectedPreparationWithFixedLimits(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tool    core.ContainerRuntimeTool
		command string
		scope   []string
		userNS  string
		fail    bool
	}{
		{name: "docker", tool: core.ContainerRuntimeDocker, command: "docker"},
		{name: "podman", tool: core.ContainerRuntimePodman, command: "podman", userNS: "keep-id"},
		{name: "nerdctl", tool: core.ContainerRuntimeNerdctl, command: "nerdctl", userNS: "host"},
		{name: "absolute-nerdctl", tool: core.ContainerRuntimeNerdctl, command: filepath.Join(t.TempDir(), "bin", "nerdctl"),
			scope: []string{"--namespace", "wfcompute-integration"}, userNS: "host"},
		{name: "inferred-docker", command: "docker"},
		{name: "absolute-nerdctl-failure", tool: core.ContainerRuntimeNerdctl, command: filepath.Join(t.TempDir(), "bin", "nerdctl"), scope: []string{"--namespace", "wfcompute-integration"}, userNS: "host", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
			opts.Tool, opts.Command, opts.RuntimeScopeArgs = tc.tool, tc.command, tc.scope
			opts.ConformanceWorkspace = t.TempDir()
			var envPath string
			runner := &integratedProbeRunner{scope: tc.scope, run: func(name string, args []string) (RuntimeCommandResult, error) {
				if name != tc.command {
					t.Fatalf("executable changed: %q", name)
				}
				for key, want := range map[string]string{
					"--pull": "never", "--log-driver": "none", "--memory": "67108864", "--cpus": "0.25",
					"--pids-limit": "64", "--tmpfs": "/tmp:rw,noexec,nosuid,nodev,size=16m",
					"--network": "none", "--cap-drop": "ALL", "--security-opt": "no-new-privileges",
					"--user": fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
					"-v":     opts.ConformanceWorkspace + ":/workspace:rw", "-w": "/workspace",
				} {
					if got := integrationArgValue(args, key); got != want {
						t.Fatalf("%s=%q want %q", key, got, want)
					}
				}
				if tc.userNS != "" && integrationArgValue(args, "--userns") != tc.userNS {
					t.Fatalf("user namespace changed: %q", args)
				}
				if !slices.Contains(args, "--read-only") || slices.Contains(args, "--privileged") ||
					!strings.HasPrefix(integrationArgValue(args, "--name"), "wfcompute-sandbox-") ||
					!strings.HasPrefix(integrationArgValue(args, "--label"), sandboxOwnerLabel+"=") {
					t.Fatalf("protected identity or isolation flags missing: %q", args)
				}
				envPath = integrationCleanupEnvPath(t, args)
				data, err := os.ReadFile(envPath)
				if err != nil || string(data) != "WFCOMPUTE_RUNTIME_PROBE=1\n" {
					t.Fatalf("private marker file unavailable: %v", err)
				}
				if strings.Contains(strings.Join(args, " "), "WFCOMPUTE_RUNTIME_PROBE=") {
					t.Fatal("env value leaked into argv")
				}
				if tc.fail {
					return RuntimeCommandResult{}, errors.New("synthetic managed runtime failure")
				}
				return RuntimeCommandResult{Stdout: []byte(validRuntimeEvidenceJSON())}, nil
			}}
			report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(t.Context())
			wantStatus := core.RuntimeBackendSupported
			if tc.fail {
				wantStatus = core.RuntimeBackendDegraded
			}
			if report.Status != wantStatus || runner.conformanceCalls != 1 {
				t.Fatalf("probe did not qualify exactly once: %+v", report)
			}
			if tc.fail && (runner.command.removed != 1 || len(report.Executors) != 0 || len(report.ExecutorProviders) != 0) {
				t.Fatalf("managed failure cleanup/eligibility incorrect: report=%+v removed=%d", report, runner.command.removed)
			}
			if runner.command.execDeadline.IsZero() || time.Until(runner.command.execDeadline) > 30*time.Second {
				t.Fatal("upstream probe deadline was lost")
			}
			for _, tool := range runner.tools {
				if tool != tc.command {
					t.Fatalf("execution/cleanup changed configured executable: %q", runner.tools)
				}
			}
			if _, err := os.Lstat(envPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("marker file survived: %v", err)
			}
		})
	}
}

func TestIntegratedProductionProfileKeepsItsDefaults(t *testing.T) {
	spec, cleanup, err := (DockerSandboxRuntime{}).prepareRunContext(t.Context(), SandboxRunRequest{
		Image: "synthetic-image", Workspace: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	}()
	if integrationArgValue(spec.Args, "--pids-limit") != "256" ||
		integrationArgValue(spec.Args, "--tmpfs") != "/tmp:rw,noexec,nosuid,nodev,size=64m" ||
		integrationArgValue(spec.Args, "--pull") != "never" {
		t.Fatalf("workload defaults changed with probe profile: %q", spec.Args)
	}
}

func TestIntegratedCancellationPreservesCaptureAndOwnedCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner := integrationCleanupDockerRunner(func(args []string) ([]byte, []byte, error) {
		integrationForceEnvRemovalFailure(t, integrationCleanupEnvPath(t, args))
		cancel()
		return []byte("partial"), nil, context.Canceled
	})
	result, err := (DockerSandboxRuntime{Runner: runner}).Run(ctx, SandboxRunRequest{
		Image: "synthetic-image", Workspace: t.TempDir(), Env: map[string]string{"SYNTHETIC": "test-value"},
	})
	var capture OutputCaptureMetadataProvider
	if !errors.Is(err, context.Canceled) || !errors.As(err, &capture) || capture.CaptureMetadata().Complete ||
		result.OutputCapture.Complete || len(result.Stdout) != 0 || runner.removed != 1 ||
		!strings.Contains(err.Error(), "remove sandbox env file") {
		t.Fatalf("cancellation/capture/owned cleanup was lost: err=%v result=%+v removed=%d", err, result, runner.removed)
	}
}

func TestIntegratedWrongOwnerNeverAuthorizesRemoval(t *testing.T) {
	primary := errors.New("synthetic command failure")
	runner := integrationCleanupDockerRunner(func(args []string) ([]byte, []byte, error) {
		integrationForceEnvRemovalFailure(t, integrationCleanupEnvPath(t, args))
		return nil, nil, primary
	})
	runner.wrongOwner = true
	_, err := (DockerSandboxRuntime{Runner: runner}).Run(t.Context(), SandboxRunRequest{
		Image: "synthetic-image", Workspace: t.TempDir(), Env: map[string]string{"SYNTHETIC": "test-value"},
	})
	if !errors.Is(err, primary) || runner.removed != 0 || !strings.Contains(err.Error(), "owner unresolved") ||
		!strings.Contains(err.Error(), "remove sandbox env file") {
		t.Fatalf("foreign ownership or env cleanup failure was hidden: err=%v removed=%d", err, runner.removed)
	}
}

func TestIntegratedUnknownToolCannotFallBack(t *testing.T) {
	opts := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
	opts.Tool, opts.Command, opts.ConformanceWorkspace = "", "unrecognized-wrapper", t.TempDir()
	runner := &integratedProbeRunner{run: func(string, []string) (RuntimeCommandResult, error) {
		t.Fatal("unsupported tool reached execution")
		return RuntimeCommandResult{}, nil
	}}
	report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(t.Context())
	if report.Status != core.RuntimeBackendDegraded || len(report.Executors) != 0 || len(report.ExecutorProviders) != 0 || runner.conformanceCalls != 0 {
		t.Fatalf("unsupported tool was qualified: %+v", report)
	}
}

func TestIntegratedProbeDoesNotWalkNerdctlDescendants(t *testing.T) {
	workspace := t.TempDir()
	nested := filepath.Join(workspace, "owned-mode-canary")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(nested)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm()&0o003 != 0 {
		t.Skip("platform cannot represent recursive-permission canary")
	}
	opts := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
	opts.Tool, opts.Command, opts.ConformanceWorkspace = core.ContainerRuntimeNerdctl, "nerdctl", workspace
	runner := &integratedProbeRunner{run: func(_ string, _ []string) (RuntimeCommandResult, error) {
		during, err := os.Stat(nested)
		if err != nil || during.Mode().Perm() != before.Mode().Perm() {
			t.Fatalf("probe recursively changed an owned descendant: info=%v err=%v", during, err)
		}
		return RuntimeCommandResult{Stdout: []byte(validRuntimeEvidenceJSON())}, nil
	}}
	report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(t.Context())
	if report.Status != core.RuntimeBackendSupported {
		t.Fatalf("probe failed: %+v", report)
	}
}
