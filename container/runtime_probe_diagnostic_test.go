package container

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// The fake models only runtime process results; the real probe creates the
// workspace, generates ownership, builds arguments, classifies and cleans up.
type diagnosticProbeRunner struct {
	lookErr, versionErr, runErr, inspectErr, removeErr error
	evidence, stderr                                   string
	foreignOwner                                       bool
	cancel                                             context.CancelFunc
	calls                                              []string
	name, owner                                        string
}

func (r *diagnosticProbeRunner) LookPath(name string) (string, error) {
	r.calls = append(r.calls, "lookup")
	return "/usr/bin/" + name, r.lookErr
}

func (r *diagnosticProbeRunner) Run(ctx context.Context, name string, args ...string) (RuntimeCommandResult, error) {
	if name != "podman" || len(args) == 0 {
		return RuntimeCommandResult{}, errors.New("unexpected runtime command")
	}
	r.calls = append(r.calls, args[0])
	switch args[0] {
	case "version":
		return RuntimeCommandResult{Stdout: []byte("4.9.3\n")}, r.versionErr
	case "run":
		for i := 0; i+1 < len(args); i++ {
			switch args[i] {
			case "--name":
				r.name = args[i+1]
			case "--label":
				r.owner = strings.TrimPrefix(args[i+1], sandboxOwnerLabel+"=")
			}
		}
		if r.name == "" || r.owner == "" || !slices.Contains(args, "--read-only") {
			return RuntimeCommandResult{}, errors.New("missing ownership or sandbox option")
		}
		if r.cancel != nil {
			r.cancel()
		}
		return RuntimeCommandResult{Stdout: []byte(r.evidence), Stderr: []byte(r.stderr)}, r.runErr
	case "inspect":
		if ctx.Err() != nil || len(args) != 6 || args[5] != r.name {
			return RuntimeCommandResult{}, errors.New("unexpected cleanup inspection scope")
		}
		if r.inspectErr != nil {
			return RuntimeCommandResult{}, r.inspectErr
		}
		owner := r.owner
		if r.foreignOwner {
			owner = "foreign"
		}
		b, _ := json.Marshal(map[string]string{"id": strings.Repeat("a", 64), "owner": owner})
		return RuntimeCommandResult{Stdout: b}, nil
	case "rm":
		if ctx.Err() != nil || !slices.Equal(args, []string{"rm", "-f", strings.Repeat("a", 64)}) {
			return RuntimeCommandResult{}, errors.New("unexpected cleanup removal scope")
		}
		return RuntimeCommandResult{}, r.removeErr
	default:
		return RuntimeCommandResult{}, errors.New("unexpected runtime operation")
	}
}

func TestRuntimeBackendProbeDiagnostic(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(*diagnosticProbeRunner, *RuntimeBackendProbeOptions)
		stage   RuntimeProbeStage
		reason  RuntimeProbeReason
		outcome RuntimeProbeOutcome
		capture RuntimeProbeCapture
		cleanup RuntimeProbeCleanup
		calls   []string
		status  core.RuntimeBackendStatus
	}{
		{"managed-bundle-unavailable", func(_ *diagnosticProbeRunner, o *RuntimeBackendProbeOptions) {
			o.InstallBurden = core.RuntimeInstallBundled
		}, "bundle", "unavailable", "failed", "not-run", "not-attempted", nil, core.RuntimeBackendUnsupported},
		{"lookup", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) { r.lookErr = exec.ErrNotFound }, "lookup", "unavailable", "failed", "not-run", "not-attempted", []string{"lookup"}, core.RuntimeBackendUnsupported},
		{"version", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.versionErr = errors.New("credential synthetic-marker")
		}, "version", "command-error", "unknown", "unconfirmed", "not-attempted", []string{"lookup", "version"}, core.RuntimeBackendDegraded},
		{"workspace", func(_ *diagnosticProbeRunner, o *RuntimeBackendProbeOptions) {
			o.ConformanceWorkspace = filepath.Join(o.ConformanceWorkspace, "not-a-directory")
			if err := os.WriteFile(o.ConformanceWorkspace, nil, 0o600); err != nil {
				panic(err)
			}
		}, "workspace", "workspace-error", "failed", "returned", "not-attempted", []string{"lookup", "version"}, core.RuntimeBackendDegraded},
		{"run-owned-remove", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.runErr = errors.New("runtime start refused")
		}, "run", "command-error", "unknown", "unconfirmed", "remove-command-succeeded", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"inspect-unresolved", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.runErr = errors.New("runtime start refused")
			r.inspectErr = errors.New("not found")
		}, "run", "command-error", "unknown", "unconfirmed", "ownership-unresolved", []string{"lookup", "version", "run", "inspect"}, core.RuntimeBackendDegraded},
		{"foreign-owner", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.runErr = errors.New("runtime start refused")
			r.foreignOwner = true
		}, "run", "command-error", "unknown", "unconfirmed", "ownership-unresolved", []string{"lookup", "version", "run", "inspect"}, core.RuntimeBackendDegraded},
		{"remove-failed", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.runErr = errors.New("runtime start refused")
			r.removeErr = errors.New("remove refused")
		}, "run", "command-error", "unknown", "unconfirmed", "remove-command-failed", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"typed-exit", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) { r.runErr = &exec.ExitError{} }, "run", "exit", "failed", "returned", "remove-command-succeeded", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"version-canceled", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) { r.versionErr = context.Canceled }, "version", "canceled", "unknown", "unconfirmed", "not-attempted", []string{"lookup", "version"}, core.RuntimeBackendDegraded},
		{"capture-incomplete-deadline", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.runErr = &CaptureIncompleteError{Metadata: OutputCaptureMetadata{Complete: false}, Cause: context.DeadlineExceeded}
		}, "run", "deadline", "unknown", "incomplete", "remove-command-succeeded", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"deadline", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) { r.runErr = context.DeadlineExceeded }, "run", "deadline", "unknown", "unconfirmed", "remove-command-succeeded", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"capture-incomplete", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.runErr = &CaptureIncompleteError{Metadata: OutputCaptureMetadata{Complete: false}}
		}, "run", "capture-incomplete", "unknown", "incomplete", "remove-command-succeeded", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"capture-limit", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.evidence = strings.Repeat("x", int(defaultProcessOutputLimit)+1)
		}, "run", "capture-limit", "unknown", "limit-exceeded", "remove-command-succeeded", []string{"lookup", "version", "run", "inspect", "rm"}, core.RuntimeBackendDegraded},
		{"malformed-evidence", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) { r.evidence = "{" }, "evidence", "invalid-evidence", "failed", "returned", "not-attempted", []string{"lookup", "version", "run"}, core.RuntimeBackendDegraded},
		{"missing-evidence", func(r *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {
			r.evidence = `{"workspace":true,"network":true,"env":true,"proof":true}`
		}, "evidence", "invalid-evidence", "failed", "returned", "not-attempted", []string{"lookup", "version", "run"}, core.RuntimeBackendDegraded},
		{"supported", func(_ *diagnosticProbeRunner, _ *RuntimeBackendProbeOptions) {}, "complete", "none", "succeeded", "returned", "not-attempted", []string{"lookup", "version", "run"}, core.RuntimeBackendSupported},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			makeProbe := func() (RuntimeBackendProbe, *diagnosticProbeRunner) {
				o := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
				o.ConformanceWorkspace = t.TempDir()
				r := &diagnosticProbeRunner{evidence: validRuntimeEvidenceJSON()}
				tc.setup(r, &o)
				return RuntimeBackendProbe{Options: o, Runner: r}, r
			}
			probe, r := makeProbe()
			report, d := probe.ProbeWithDiagnostic(t.Context())
			if d.Stage != tc.stage || d.Reason != tc.reason || d.Outcome != tc.outcome || d.Capture != tc.capture || d.ContainerCleanup != tc.cleanup || report.Status != tc.status {
				t.Fatalf("diagnostic=%+v status=%s", d, report.Status)
			}
			wantWorkspace := RuntimeProbeWorkspaceCleanup("not-attempted")
			if slices.Contains(tc.calls, "run") {
				wantWorkspace = "attempted-unverified"
			}
			if d.WorkspaceCleanup != wantWorkspace || !slices.Equal(r.calls, tc.calls) {
				t.Fatalf("cleanup=%s calls=%v want=%v", d.WorkspaceCleanup, r.calls, tc.calls)
			}
			if report.Status != core.RuntimeBackendSupported && (len(report.Executors) != 0 || len(report.ExecutorProviders) != 0) {
				t.Fatal("failed probe advertises capability")
			}
			if strings.Contains(report.Reason, "synthetic-marker") {
				t.Fatal("unredacted reason")
			}
			legacy, l := makeProbe()
			old := legacy.Probe(t.Context())
			// A workspace path can enter a redacted reason on error; the valid
			// fixed report and all non-workspace error paths must remain exact.
			if tc.name != "workspace" && !reflect.DeepEqual(old, report) {
				t.Fatalf("legacy report changed: %+v vs %+v", old, report)
			}
			if !slices.Equal(l.calls, tc.calls) {
				t.Fatalf("legacy call sequence changed: %v", l.calls)
			}
		})
	}
}

func TestRuntimeBackendProbeDiagnosticCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI})
	o.ConformanceWorkspace = t.TempDir()
	r := &diagnosticProbeRunner{evidence: validRuntimeEvidenceJSON(), cancel: cancel}
	report, d := (RuntimeBackendProbe{Options: o, Runner: r}).ProbeWithDiagnostic(ctx)
	if report.Status != core.RuntimeBackendDegraded || d.Stage != "run" || d.Reason != "canceled" || d.Outcome != "unknown" || d.ContainerCleanup != "remove-command-succeeded" || !slices.Equal(r.calls, []string{"lookup", "version", "run", "inspect", "rm"}) {
		t.Fatalf("canceled diagnostic=%+v report=%+v calls=%v", d, report, r.calls)
	}
}

// The context changes on its second Err observation. A single snapshot must
// drive both the primary diagnostic and cleanup admission for this command.
type diagnosticBoundaryContext struct {
	context.Context
	errs  []error
	calls int
}

func (c *diagnosticBoundaryContext) Err() error {
	i := c.calls
	c.calls++
	if i >= len(c.errs) {
		return c.errs[len(c.errs)-1]
	}
	return c.errs[i]
}

func TestRuntimeProbeDiagnosticContextObservation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		errs       []error
		commandErr error
		reason     RuntimeProbeReason
		outcome    RuntimeProbeOutcome
		capture    RuntimeProbeCapture
		cleanup    bool
	}{
		{"cancellation-after-observation", []error{nil, context.Canceled}, nil, "none", "succeeded", "returned", false},
		{"cancellation-at-observation", []error{context.Canceled, context.Canceled}, nil, "canceled", "unknown", "returned", true},
		{"deadline-with-incomplete-capture", []error{context.DeadlineExceeded, context.DeadlineExceeded}, &CaptureIncompleteError{Metadata: OutputCaptureMetadata{Complete: false}}, "deadline", "unknown", "incomplete", true},
		{"command-error-before-later-cancel", []error{nil, context.Canceled}, errors.New("runtime failed"), "command-error", "unknown", "unconfirmed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &diagnosticBoundaryContext{Context: t.Context(), errs: tc.errs}
			reason, outcome, capture, observed := observeProbeCommand(ctx, tc.commandErr)
			if ctx.calls != 1 || reason != tc.reason || outcome != tc.outcome || capture != tc.capture || (tc.commandErr != nil || observed != nil) != tc.cleanup || !errors.Is(observed, tc.errs[0]) {
				t.Fatalf("observations=%d reason=%s outcome=%s capture=%s observed=%v", ctx.calls, reason, outcome, capture, observed)
			}
		})
	}
}
