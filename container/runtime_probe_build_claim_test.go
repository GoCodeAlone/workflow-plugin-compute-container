package container

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestCommandConformanceConstructorsDoNotRequestBuild(t *testing.T) {
	probes := DockerCompatibleRuntimeProbes(&commandProfileRunner{}, time.Unix(1_700_000_000, 0).UTC())
	probes = append(probes, ManagedContainerdRuntimeProbe(nil, &commandProfileRunner{}, time.Unix(1_700_000_000, 0).UTC()))
	for _, probe := range probes {
		t.Run(probe.Options.BackendID, func(t *testing.T) {
			if !slices.Equal(probe.Options.RuntimeProfiles, []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI}) {
				t.Fatalf("generic command preset requests unqualified profiles: %v", probe.Options.RuntimeProfiles)
			}
		})
	}
}

func TestCommandConformanceFiltersRequestedProfiles(t *testing.T) {
	for _, tc := range []struct {
		name     string
		profiles []core.RuntimeProfile
		wantOCI  bool
	}{
		{"command", []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI}, true},
		{"legacy-command-and-build", []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI, core.RuntimeProfileContainerBuild}, true},
		{"build-only", []core.RuntimeProfile{core.RuntimeProfileContainerBuild}, false},
		{"unknown-only", []core.RuntimeProfile{"future-unqualified-v1"}, false},
		{"no-profile", nil, false},
		{"command-and-unknown", []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI, "future-unqualified-v1"}, true},
		{"duplicate-command-and-build", []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI, core.RuntimeProfileContainerBuild, core.RuntimeProfileSandboxedOCI}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.profiles)
			opts := podmanProbeOptions(tc.profiles)
			opts.ConformanceWorkspace = t.TempDir()
			runner := &commandProfileRunner{}
			report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(t.Context())
			if !slices.Equal(tc.profiles, original) || !slices.Equal(opts.RuntimeProfiles, original) {
				t.Fatal("probe mutated the caller's requested profiles")
			}
			assertCommandProfileReport(t, report, tc.wantOCI)
			if tc.wantOCI {
				if runner.lookups != 1 || runner.versionCalls != 1 || runner.runCalls != 1 {
					t.Fatalf("command qualification count changed: %+v", runner)
				}
				if report.Evidence.Digest != runtimeBackendEvidenceDigest(report) {
					t.Fatal("metadata-derived evidence digest did not use the filtered report")
				}
			} else if runner.lookups != 0 || runner.versionCalls != 0 || runner.runCalls != 0 {
				t.Fatalf("unqualified request caused runtime operations: %+v", runner)
			}
		})
	}
}

func TestCommandConformanceCannotQualifyBuildFromEvidenceLabels(t *testing.T) {
	for _, buildOnly := range []bool{false, true} {
		name := "mixed-request"
		profiles := []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI, core.RuntimeProfileContainerBuild}
		if buildOnly {
			name, profiles = "build-only-request", []core.RuntimeProfile{core.RuntimeProfileContainerBuild}
		}
		t.Run(name, func(t *testing.T) {
			opts := podmanProbeOptions(profiles)
			opts.ConformanceWorkspace = t.TempDir()
			opts.ConformanceProfiles = []string{"container-build-v1"}
			opts.ConformanceCommand = []string{"synthetic-build-labeled-command"}
			runner := &commandProfileRunner{evidence: `{"workspace":true,"network":true,"env":true,"proof":true,"cleanup":true,"build":true,"details":["container-build-v1"]}`}
			report := (RuntimeBackendProbe{Options: opts, Runner: runner}).Probe(t.Context())
			assertCommandProfileReport(t, report, !buildOnly)
		})
	}
}

func TestCommandConformanceFailureNeverAdvertisesExecutors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		runner commandProfileRunner
		status core.RuntimeBackendStatus
	}{
		{"missing-runtime", commandProfileRunner{lookupErr: exec.ErrNotFound}, core.RuntimeBackendUnsupported},
		{"version-failure", commandProfileRunner{versionErr: errors.New("synthetic version failure")}, core.RuntimeBackendDegraded},
		{"conformance-failure", commandProfileRunner{runErr: errors.New("synthetic conformance failure")}, core.RuntimeBackendDegraded},
		{"incomplete-evidence", commandProfileRunner{evidence: `{"workspace":true}`}, core.RuntimeBackendDegraded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := podmanProbeOptions([]core.RuntimeProfile{core.RuntimeProfileSandboxedOCI, core.RuntimeProfileContainerBuild})
			opts.ConformanceWorkspace = t.TempDir()
			report := (RuntimeBackendProbe{Options: opts, Runner: &tc.runner}).Probe(t.Context())
			if report.Status != tc.status || len(report.ExecutorProviders) != 0 || len(report.Executors) != 0 || slices.Contains(report.RuntimeProfiles, core.RuntimeProfileContainerBuild) {
				t.Fatalf("failed command probe advertised eligibility: %+v", report)
			}
			if err := report.Validate(); err != nil {
				t.Fatalf("failure report violates existing protocol: %v", err)
			}
		})
	}
}

func TestCommandConformanceTopologyRemainsConfiguredMetadata(t *testing.T) {
	probes := DockerCompatibleRuntimeProbes(nil, time.Unix(1_700_000_000, 0).UTC())
	for _, probe := range probes {
		t.Run(probe.Options.BackendID, func(t *testing.T) {
			configuredMode := probe.Options.IsolationMode
			probe.Options.ConformanceWorkspace = t.TempDir()
			probe.Runner = &commandProfileRunner{}
			report := probe.Probe(t.Context())
			assertCommandProfileReport(t, report, true)
			if report.IsolationMode != configuredMode || !slices.Contains(report.Constraints, "isolation_mode is configured metadata; topology was not measured") {
				t.Fatalf("configured topology was changed or presented without its limit: %+v", report)
			}
		})
	}
}

func TestCommandConformanceExecutorClaimsExcludeBuild(t *testing.T) {
	for _, profiles := range [][]core.RuntimeProfile{
		{core.RuntimeProfileContainerBuild},
		{core.RuntimeProfileSandboxedOCI, core.RuntimeProfileContainerBuild},
		{"future-unqualified-v1"},
	} {
		providers, executors := executorClaimsForRuntimeProfiles(profiles, "synthetic-version")
		if slices.Contains(providers, SandboxedContainerBuildProviderName) {
			t.Fatalf("generic command helper manufactured a build provider: %v", providers)
		}
		for _, executor := range executors {
			if executor.Provider != SandboxedCommandProviderName {
				t.Fatalf("generic command helper manufactured an unqualified executor: %+v", executor)
			}
		}
	}
}

func assertCommandProfileReport(t *testing.T, report core.RuntimeBackendReport, wantOCI bool) {
	t.Helper()
	if slices.Contains(report.RuntimeProfiles, core.RuntimeProfileContainerBuild) || slices.Contains(report.ExecutorProviders, SandboxedContainerBuildProviderName) {
		t.Fatalf("generic command conformance advertised a build profile/provider: %+v", report)
	}
	if wantOCI {
		if report.Status != core.RuntimeBackendSupported || !slices.Equal(report.RuntimeProfiles, []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI}) ||
			!slices.Equal(report.ExecutorProviders, []string{SandboxedCommandProviderName}) || len(report.Executors) != 1 || report.Executors[0].Provider != SandboxedCommandProviderName {
			t.Fatalf("command qualification was lost or expanded: %+v", report)
		}
	} else if report.Status != core.RuntimeBackendUnsupported || len(report.RuntimeProfiles) != 0 || len(report.ExecutorProviders) != 0 || len(report.Executors) != 0 || report.Reason == "" {
		t.Fatalf("unqualified request silently acquired support: %+v", report)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("report violates the existing protocol: %v", err)
	}
}

// This runner substitutes only the external CLI. Probe/report production code
// is exercised; no executable, container, listener or network request is used.
type commandProfileRunner struct {
	lookupErr, versionErr, runErr error
	evidence                      string
	lookups, versionCalls         int
	runCalls                      int
	name, owner                   string
}

func (r *commandProfileRunner) LookPath(name string) (string, error) {
	r.lookups++
	return name, r.lookupErr
}

func (r *commandProfileRunner) Run(_ context.Context, _ string, args ...string) (RuntimeCommandResult, error) {
	if len(args) > 0 && args[0] == "version" {
		r.versionCalls++
		return RuntimeCommandResult{Stdout: []byte("5.0.0")}, r.versionErr
	}
	if slices.Contains(args, "run") {
		r.runCalls++
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--name" {
				r.name = args[i+1]
			}
			if args[i] == "--label" {
				r.owner = strings.TrimPrefix(args[i+1], sandboxOwnerLabel+"=")
			}
		}
		evidence := r.evidence
		if evidence == "" {
			evidence = validRuntimeEvidenceJSON()
		}
		return RuntimeCommandResult{Stdout: []byte(evidence)}, r.runErr
	}
	if slices.Contains(args, "inspect") && len(args) > 0 && args[len(args)-1] == r.name && r.name != "" && r.owner != "" {
		payload, err := json.Marshal(map[string]string{"id": strings.Repeat("b", 64), "owner": r.owner})
		return RuntimeCommandResult{Stdout: payload}, err
	}
	if len(args) >= 3 && slices.Equal(args[len(args)-3:], []string{"rm", "-f", strings.Repeat("b", 64)}) {
		return RuntimeCommandResult{}, nil
	}
	return RuntimeCommandResult{}, errors.New("unexpected synthetic command operation")
}
