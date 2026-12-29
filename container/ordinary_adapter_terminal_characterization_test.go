package container

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// The ordinary adapter still uses a terminal CombinedOutput contract. This
// fixture delays that existing fake's return, not a live engine or gate.
type ordinaryTerminalBarrierRunner struct {
	recorded                  captureDockerCommandRunner
	terminal                  fakeDockerCommandRunner
	entered, finish, returned chan struct{}
	versionCalls, runCalls    int
}

func (r *ordinaryTerminalBarrierRunner) CombinedOutput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	if name != "docker" || len(stdin) != 0 || len(args) == 0 {
		return nil, nil, errors.New("unexpected ordinary fixture invocation")
	}
	switch args[0] {
	case "version":
		r.versionCalls++
		if !slices.Equal(args, []string{"version"}) || r.versionCalls != 1 {
			return nil, nil, errors.New("unexpected ordinary availability call")
		}
		return nil, nil, nil
	case "run":
		r.runCalls++
		if r.runCalls != 1 {
			return nil, nil, errors.New("unexpected repeated ordinary run")
		}
		if _, _, err := r.recorded.CombinedOutput(ctx, stdin, name, args...); err != nil {
			return nil, nil, err
		}
		defer close(r.returned)
		close(r.entered)
		select {
		case <-r.finish:
			return r.terminal.CombinedOutput(ctx, stdin, name, args...)
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	default:
		return nil, nil, errors.New("unexpected ordinary fixture command")
	}
}

func TestOrdinarySandboxAdapterTerminalCharacterization(t *testing.T) {
	frame := fixtureReleaseFrame()
	prefix := "wfcompute-payload-ready-v1 " + frame.Nonce + " " + frame.PlanDigest + "\n"
	for _, tc := range []struct {
		name, stdout string
	}{
		{"ordinary_terminal_output", "fixture-output\n"},
		{"ready_looking_bytes_are_ordinary_output", prefix + "fixture-output\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const stderr = "fixture-stderr\n"
			command := []string{"fixture-command", "literal-argument"}
			const image = "fixture-image"
			limit := int64(len(tc.stdout) + len(stderr))
			invocation, err := NewSandboxedCommandInvocation(SandboxedCommandInvocationOptions{
				TaskID:    "fixture-task",
				LeaseID:   "fixture-lease",
				Image:     image,
				Workspace: t.TempDir(),
				Network:   SandboxNetworkNone,
				Timeout:   10 * time.Second,
				Workload:  core.CommandWorkload{Args: command},
				Limits:    core.ResourceLimits{OutputBytes: limit},
			})
			if err != nil {
				t.Fatal(err)
			}
			runner := &ordinaryTerminalBarrierRunner{
				terminal: fakeDockerCommandRunner{stdout: []byte(tc.stdout), stderr: []byte(stderr)},
				entered:  make(chan struct{}),
				finish:   make(chan struct{}),
				returned: make(chan struct{}),
			}
			adapter := SandboxRuntimeCommandAdapter{Runtime: DockerSandboxRuntime{Tool: "docker", Runner: runner}}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			type outcome struct {
				result core.RuntimeExecutionResult
				err    error
			}
			done := make(chan outcome, 1)
			joined := false
			t.Cleanup(func() {
				cancel()
				if !joined {
					// The synthetic runner responds to cancellation and all
					// other commands return immediately. Never move to the
					// next subtest before this owned adapter call returns.
					// The future outer Go test watchdog bounds a defect here.
					<-done
				}
			})
			go func() {
				result, err := adapter.RunSandboxedCommand(ctx, invocation)
				done <- outcome{result: result, err: err}
			}()
			// The actual runtime reached the injected CombinedOutput call.
			// Its recorded argv is complete before this notification. The
			// terminal fake cannot return until we close finish or cancel.
			select {
			case <-runner.entered:
			case got := <-done:
				joined = true
				t.Fatalf("ordinary adapter returned before its run call: %v", got.err)
			case <-ctx.Done():
				t.Fatal("ordinary adapter did not enter its run call")
			}
			args := runner.recorded.args
			if runner.recorded.tool != "docker" || len(args) < 3 ||
				args[0] != "run" || !slices.Equal(args[len(args)-3:], append([]string{image}, command...)) ||
				slices.Contains(args, "-i") || slices.Contains(args, "--interactive") {
				t.Fatal("ordinary runtime command changed")
			}
			// No elapsed-time inference about an observer or unread pipes:
			// this explicitly releases only the terminal fake return.
			close(runner.finish)
			var got outcome
			select {
			case got = <-done:
				joined = true
			case <-ctx.Done():
				t.Fatal("ordinary adapter result did not join")
			}
			select {
			case <-runner.returned:
			default:
				t.Fatal("ordinary adapter completed without the terminal fake return")
			}
			if got.err != nil || ctx.Err() != nil || runner.versionCalls != 1 || runner.runCalls != 1 {
				t.Fatalf("ordinary terminal invocation failed: %v", got.err)
			}
			// The stock path returns all bytes, including a READY-looking
			// prefix, as ordinary workload output. This is not a gate.
			if got.result.ExitCode != 0 || string(got.result.Stdout) != tc.stdout ||
				string(got.result.Stderr) != stderr || got.result.ResourceUsage.OutputBytes != limit ||
				got.result.ArtifactHash != "" || len(got.result.Artifacts) != 0 {
				t.Fatal("ordinary terminal bytes or accounting changed")
			}
		})
	}
}
