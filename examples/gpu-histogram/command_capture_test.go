package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/GoCodeAlone/workflow-plugin-compute-container/container"
	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// Exercise image input and exact JSON encoding with synthetic device counts.
// An injected runner supplies those bytes without starting an engine or GPU.
func histogramWire(t *testing.T, pixels []byte, counts [256]uint32) []byte {
	t.Helper()
	image := fstest.MapFS{"pixels.raw": {Data: pixels, Mode: 0444}}
	var out bytes.Buffer
	err := run([]string{"run", sampleUUID, "--image"}, nil, &out, image, func(uuid string, in []byte) ([256]uint32, error) {
		if uuid != sampleUUID || !bytes.Equal(in, pixels) {
			t.Fatal("image or assignment changed")
		}
		return counts, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type histogramRunner struct {
	t              *testing.T
	stdout, stderr []byte
	incomplete     bool
	runs, inspects int
}

func (r *histogramRunner) CombinedOutput(_ context.Context, in []byte, tool string, args ...string) ([]byte, []byte, error) {
	if tool != "docker" || len(in) != 0 || len(args) == 0 {
		r.t.Fatal("unexpected tool, stdin or empty command")
	}
	switch args[0] {
	case "version":
		return []byte("fixture"), nil, nil
	case "info":
		return []byte(`{"OSType":"linux","MemoryLimit":true,"SwapLimit":true,"CPUCfsQuota":true,"CPUCfsPeriod":true,"PidsLimit":true}`), nil, nil
	case "image":
		return []byte("null"), nil, nil
	case "run":
		r.runs++
		want := []string{"fixture", "gpu-histogram", "run", sampleUUID, "--image"}
		if len(args) < len(want) || !slices.Equal(args[len(args)-len(want):], want) {
			r.t.Fatal("unexpected histogram invocation")
		}
		if r.incomplete {
			return r.stdout, r.stderr, &container.CaptureIncompleteError{Cause: context.DeadlineExceeded}
		}
		return r.stdout, r.stderr, nil
	case "inspect":
		// The runtime checks ownership after a capture error. No actual
		// container exists, so no removal can be authorized.
		r.inspects++
		return nil, nil, errors.New("no fixture container")
	default:
		r.t.Fatal("unexpected engine operation")
		return nil, nil, nil
	}
}

// Success metadata is only available before conversion to a portable result.
type histogramObserver struct {
	container.SandboxRuntime
	capture container.OutputCaptureMetadata
}

func (o *histogramObserver) Run(ctx context.Context, req container.SandboxRunRequest) (container.SandboxRunResult, error) {
	if !req.ReadOnlyWorkspace || req.Network != "none" || len(req.DataMounts) != 0 {
		return container.SandboxRunResult{}, errors.New("unexpected workspace or network")
	}
	result, err := o.SandboxRuntime.Run(ctx, req)
	o.capture = result.OutputCapture
	return result, err
}

func TestHistogramCommandCapture(t *testing.T) {
	// A clipped exposure ramp with empty odd bins and a known diagonal sum.
	ramp := make([]byte, 256*256)
	for i := range ramp {
		ramp[i] = byte(min(255, max(0, 2*(i%256+i/256-128))))
	}
	counts := [256]uint32{0: 8385, 255: 32640}
	for k := 1; k <= 127; k++ {
		counts[2*k] = uint32(129 + k)
	}
	line := histogramWire(t, ramp, counts)
	if len(line) != 940 || fmt.Sprintf("%x", sha256.Sum256(line)) != "ac8d3056a40cbb87e38d6f12cab8d79238ff5f4f8f5248d393191be9fc78515c" {
		t.Fatal("exposure ramp wire format changed")
	}

	// Maximize decimal digits under 16 MiB. A 158th six-digit bin would
	// need 16,780,000 pixels, beyond the input limit.
	large := make([]byte, 0, 16_690_000)
	for i := range counts {
		n := 10_000
		if i < 157 {
			n = 100_000
		}
		counts[i] = uint32(n)
		for range n {
			large = append(large, byte(i))
		}
	}
	longest := histogramWire(t, large, counts)
	if len(longest) != 1860 {
		t.Fatal("unexpected maximal histogram length")
	}

	for _, tc := range []struct {
		name           string
		pixels, stdout []byte
		stderr         string
		limit          int64
		incomplete     bool
		missingLF      bool
	}{
		{name: "ramp", pixels: ramp, stdout: line, limit: 940},
		{name: "missing_lf", pixels: ramp, stdout: line[:len(line)-1], limit: 940, missingLF: true},
		{name: "maximal", pixels: large, stdout: longest, limit: 1860},
		{name: "one_short", pixels: large, stdout: longest, limit: 1859},
		{name: "shared_limit", pixels: large, stdout: longest, stderr: "!", limit: 1860},
		{name: "valid_tail", pixels: ramp, stdout: append([]byte("!"), line...), limit: 940},
		{name: "incomplete", pixels: ramp, stdout: line, limit: 940, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			inv, err := container.NewSandboxedCommandInvocation(container.SandboxedCommandInvocationOptions{
				TaskID: "histogram", LeaseID: "fixture", Image: "fixture", Workspace: workspace, Network: "none",
				Workload: core.CommandWorkload{Args: []string{"gpu-histogram", "run", sampleUUID, "--image"}},
				Limits:   core.ResourceLimits{CPUPercent: 100, MemoryBytes: 64 << 20, WorkspaceBytes: 1024, OutputBytes: tc.limit},
			})
			if err != nil {
				t.Fatal(err)
			}
			runner := &histogramRunner{t: t, stdout: tc.stdout, stderr: []byte(tc.stderr), incomplete: tc.incomplete}
			observer := &histogramObserver{SandboxRuntime: container.DockerSandboxRuntime{Runner: runner, ReadOnlyWorkspace: true}}
			adapter := container.SandboxRuntimeCommandAdapter{Runtime: observer, ReadOnlyWorkspace: true}
			result, err := adapter.RunSandboxedCommand(t.Context(), inv)
			if runner.runs != 1 || result.ArtifactHash != "" || len(result.Artifacts) != 0 || len(result.ResultPreview) != 0 {
				t.Fatal("expected one stdout-only invocation")
			}
			if tc.incomplete {
				var incomplete *container.CaptureIncompleteError
				if !errors.As(err, &incomplete) || !errors.Is(err, context.DeadlineExceeded) || incomplete.Metadata != observer.capture ||
					observer.capture.Complete || runner.inspects != 1 || result.ExitCode == 0 ||
					len(result.Stdout)+len(result.Stderr) != 0 || result.ResourceUsage.OutputBytes != 0 {
					t.Fatal("incomplete drain exposed a result")
				}
				return
			}

			total := int64(len(tc.stdout) + len(tc.stderr))
			limited := total > tc.limit
			want := container.OutputCaptureMetadata{
				Complete: true, StdoutOriginalSizeBytes: int64(len(tc.stdout)), StderrOriginalSizeBytes: int64(len(tc.stderr)),
				StdoutTruncated: limited,
			}
			if observer.capture != want || result.ResourceUsage.OutputBytes != total || string(result.Stderr) != tc.stderr {
				t.Fatal("stream boundaries or original counts changed")
			}
			if limited {
				var limit *container.OutputLimitError
				if !errors.As(err, &limit) || limit.Metadata != want || runner.inspects != 1 || result.ExitCode == 0 ||
					result.ResourceUsage.LimitHit != "output" || !bytes.Equal(result.Stdout, tc.stdout[1:]) {
					t.Fatal("expected a rejected one-byte overrun with the exact retained tail")
				}
				// A retained tail can be a valid histogram in its own right.
				if tc.name == "valid_tail" && verifyResult(tc.pixels, sampleUUID, result.Stdout) != nil {
					t.Fatal("control did not retain a complete valid histogram")
				}
				return
			}
			if err != nil || runner.inspects != 0 || result.ExitCode != 0 || result.ResourceUsage.LimitHit != "" || !bytes.Equal(result.Stdout, tc.stdout) {
				t.Fatalf("unexpected capture result: %v", err)
			}
			// The runner can report success with a shortened line. Matching
			// stream lengths alone cannot establish an exact result.
			verifyErr := verifyResult(tc.pixels, sampleUUID, result.Stdout)
			if (verifyErr != nil) != tc.missingLF {
				t.Fatal("unexpected verification of captured bytes")
			}
		})
	}
}
