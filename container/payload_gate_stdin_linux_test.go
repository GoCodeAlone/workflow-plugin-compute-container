//go:build linux

package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	fixedGateChildMarker       = "WFCOMPUTE_FIXED_GATE_STDIN_FIXTURE"
	fixedGateChildCase         = "WFCOMPUTE_FIXED_GATE_STDIN_CASE"
	fixedGateChildDev          = "WFCOMPUTE_FIXED_GATE_STDIN_DEV"
	fixedGateChildIno          = "WFCOMPUTE_FIXED_GATE_STDIN_INO"
	fixedGateChildSetupExit    = 41
	fixedGateChildRefusedExit  = 42
	fixedGateChildDeadlineExit = 43
	fixedGateChildCustodyExit  = 44
	fixedGateChildMetadataExit = 45
)

func fixedGateChildArgs() []string {
	return []string{"-test.run=^TestFixedGateStdinReceiver$", "-test.count=1"}
}

func fixedGateChildCases() []string {
	return []string{
		"matched_full_frame_actual_eof",
		"partial_frame_actual_eof",
		"mismatch_full_frame_actual_eof",
		"trailer_after_complete_frame",
		"complete_frame_without_eof",
		"no_data_deadline",
		"metadata_mismatch_before_mutation",
	}
}

func fixedGateChildIdentityEnv(key string) (uint64, bool) {
	raw := os.Getenv(key)
	n, err := strconv.ParseUint(raw, 10, 64)
	return n, err == nil && strconv.FormatUint(n, 10) == raw
}

// Isolated self-test child only. This role marker is not authorization.
// No payload or engine is ever started. Status/receipt are fixed synthetic
// observations of actual fd0 operations.
func runFixedGateStdinFixtureChild() {
	name := os.Getenv(fixedGateChildCase)
	dev, devOK := fixedGateChildIdentityEnv(fixedGateChildDev)
	ino, inoOK := fixedGateChildIdentityEnv(fixedGateChildIno)
	if !devOK || !inoOK || !slices.Contains(fixedGateChildCases(), name) {
		os.Exit(fixedGateChildSetupExit)
	}
	before, flags, err := fixedGateStdinFacts()
	if err != nil || flags != unix.O_RDONLY {
		os.Exit(fixedGateChildSetupExit)
	}
	expected := fixedGateStdinIdentity{dev: dev, ino: ino}
	mismatch := name == "metadata_mismatch_before_mutation"
	if (before != expected) != mismatch {
		os.Exit(fixedGateChildSetupExit)
	}
	duration := payloadReleaseDeadline
	if name == "complete_frame_without_eof" || name == "no_data_deadline" {
		duration = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	frame := fixtureReleaseFrame()
	p, err := acquireFixedGateStdin(ctx, fixedGateTrustedChild, expected, frame)
	if mismatch {
		// Independently read actual fd0 after the refusal, before process
		// teardown. The same pipe remains open with exact unchanged flags.
		after, afterFlags, afterErr := fixedGateStdinFacts()
		if p != nil || !errors.Is(err, errFixedGateStdinIdentity) || afterErr != nil ||
			after != before || afterFlags != flags || fixedGateStdinAcquired.Load() {
			os.Exit(fixedGateChildSetupExit)
		}
		os.Exit(fixedGateChildMetadataExit)
	}
	if err != nil || p == nil {
		os.Exit(fixedGateChildSetupExit)
	}
	if p.identity != before || p.flags != unix.O_RDONLY|unix.O_NONBLOCK {
		_ = p.close()
		os.Exit(fixedGateChildSetupExit)
	}
	// Synthetic armed indication only. A real trusted role must wait for
	// independently authorized release. Here no actual payload exists.
	ready := payloadReadyPrefix + " " + frame.Nonce + " " + frame.PlanDigest + "\n"
	if _, err := fmt.Fprint(os.Stdout, ready); err != nil {
		_ = p.close()
		os.Exit(fixedGateChildSetupExit)
	}
	err = p.receive()
	// The returned close result is authoritative; a second receive must
	// refuse. Verify the original fixed fd0 actually closed in this child.
	_, closedErr := unix.FcntlInt(0, unix.F_GETFL, 0)
	if errors.Is(err, errFixedGateStdinCustody) || !p.closed.Load() ||
		!errors.Is(closedErr, unix.EBADF) || !errors.Is(p.receive(), errPayloadReleaseRefused) {
		os.Exit(fixedGateChildCustodyExit)
	}
	switch {
	case err == nil:
		if _, err := fmt.Fprintf(os.Stdout, "wfcompute-fixed-gate-stdin-accepted-v1 %d %d %d\n", p.identity.dev, p.identity.ino, p.flags); err != nil {
			os.Exit(fixedGateChildSetupExit)
		}
		os.Exit(0)
	case errors.Is(err, errFixedGateStdinDeadline):
		if time.Now().Before(p.deadline) {
			os.Exit(fixedGateChildSetupExit)
		}
		os.Exit(fixedGateChildDeadlineExit)
	case errors.Is(err, errPayloadReleaseRefused):
		os.Exit(fixedGateChildRefusedExit)
	default:
		os.Exit(fixedGateChildSetupExit)
	}
}

func TestFixedGateStdinReceiver(t *testing.T) {
	if marker := os.Getenv(fixedGateChildMarker); marker != "" {
		if marker != "v1" || !slices.Equal(os.Args[1:], fixedGateChildArgs()) {
			t.Fatal("invalid fixed gate fixture child invocation")
		}
		runFixedGateStdinFixtureChild()
		return
	}
	for _, name := range fixedGateChildCases() {
		t.Run(name, func(t *testing.T) { checkFixedGateStdinChild(t, name) })
	}
}

func checkFixedGateStdinChild(t *testing.T, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	frame := fixtureReleaseFrame()
	release, err := newOwnedPayloadReleasePipe()
	if err != nil {
		t.Fatal("owned fixture release pipe unavailable")
	}
	defer release.close()
	raw, err := release.reader.SyscallConn()
	if err != nil {
		t.Fatal("fixture reader identity unavailable")
	}
	var original unix.Stat_t
	var statErr error
	// Exclusive read usage transfers before Start. Do not call Fd or
	// read from the parent's description during or after transfer.
	if err := raw.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &original) }); err != nil || statErr != nil || original.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatal("fixture pipe identity unavailable")
	}
	expected := fixedGateStdinIdentity{dev: uint64(original.Dev), ino: uint64(original.Ino)}
	if name == "metadata_mismatch_before_mutation" {
		expected.ino ^= 1
		if expected.ino == 0 {
			expected.ino = 2
		}
	}
	out, err := newOwnedGateOutput(ctx, frame.Nonce, frame.PlanDigest, 512)
	if err != nil {
		t.Fatal("owned fixture outputs unavailable")
	}
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) {
		cancel()
		_, _, _, _ = out.finish()
		t.Fatal("fixed fixture executable unavailable")
	}
	cmd := exec.CommandContext(ctx, executable, fixedGateChildArgs()...)
	cmd.Env = []string{
		fixedGateChildMarker + "=v1",
		fixedGateChildCase + "=" + name,
		fixedGateChildDev + "=" + strconv.FormatUint(expected.dev, 10),
		fixedGateChildIno + "=" + strconv.FormatUint(expected.ino, 10),
	}
	cmd.Stdin = release.reader
	cmd.Stdout = out.writers[0]
	cmd.Stderr = out.writers[1]
	cmd.WaitDelay = processPipeWait
	started, waited := false, false
	// Absolute test watchdog bounds any defect in the direct Wait or
	// output joins. Never leave an owned child for the next subtest.
	defer func() {
		cancel()
		release.close()
		if started && !waited {
			_ = cmd.Wait()
		}
		if !out.finishUsed.Load() {
			_, _, _, _ = out.finish()
		}
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal("fixed fixture child start failed")
	}
	started = true
	mismatch := name == "metadata_mismatch_before_mutation"
	closeErr := release.reader.Close()
	for _, w := range out.writers {
		err := w.Close()
		// A rejected metadata child may exit without READY before the
		// second local close. Only its exact output cancellation callback
		// can have closed that owned duplicate; join it in this case.
		if mismatch && errors.Is(err, os.ErrClosed) && out.ctx.Err() != nil {
			<-out.cancelDone
			continue
		}
		closeErr = errors.Join(closeErr, err)
	}
	if closeErr != nil {
		t.Fatal("fixture child endpoint transfer unconfirmed")
	}
	noData := name == "no_data_deadline"
	held := name == "complete_frame_without_eof"
	readyErr := out.awaitReady()
	if mismatch {
		if !errors.Is(readyErr, errGateReadyRefused) {
			t.Fatal("metadata mismatch emitted armed prefix")
		}
	} else if readyErr != nil {
		t.Fatal("fixture child did not arm its inherited receiver")
	}
	writerClosed := false
	if !mismatch && !noData {
		// Local test transfer observation only; no grant or release
		// authority is represented by this marker.
		if err := out.observeTransferAttempt(); err != nil {
			t.Fatal(err)
		}
		if name == "matched_full_frame_actual_eof" {
			if err := release.send(ctx, frame); err != nil {
				t.Fatal("fixture send unconfirmed")
			}
			writerClosed = true
		} else {
			rawFrame, err := releaseFrameBytes(frame)
			if err != nil {
				t.Fatal(err)
			}
			wire := string(rawFrame)
			switch name {
			case "partial_frame_actual_eof":
				wire = wire[:20]
			case "mismatch_full_frame_actual_eof":
				wire = strings.Replace(wire, frame.Nonce, strings.Repeat("d", 64), 1)
			case "trailer_after_complete_frame":
				wire += "!"
			}
			if sessionWrite(release.writer, wire) != nil {
				t.Fatal("fixture malformed or held write failed")
			}
			if !held {
				if release.writer.Close() != nil {
					t.Fatal("fixture writer close failed")
				}
				writerClosed = true
			}
		}
	}
	// Withheld or held-writer cases retain the only writer until actual
	// child exit. A timeout cannot be mistaken for peer-observed EOF.
	waitErr := cmd.Wait()
	waited = true
	if !writerClosed && release.writer.Close() != nil {
		t.Fatal("fixture writer closure failed")
	}
	if ctx.Err() != nil || errors.Is(waitErr, exec.ErrWaitDelay) || cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
		t.Fatal("fixture child direct wait unconfirmed")
	}
	stdout, stderr, meta, captureErr := out.finish()
	wantExit := fixedGateChildRefusedExit
	switch name {
	case "matched_full_frame_actual_eof":
		wantExit = 0
	case "complete_frame_without_eof", "no_data_deadline":
		wantExit = fixedGateChildDeadlineExit
	case "metadata_mismatch_before_mutation":
		wantExit = fixedGateChildMetadataExit
	}
	if wantExit == 0 {
		if waitErr != nil || cmd.ProcessState.ExitCode() != 0 {
			t.Fatal("matched inherited receiver did not accept exact frame and EOF")
		}
	} else {
		var exited *exec.ExitError
		if !errors.As(waitErr, &exited) || exited.ExitCode() != wantExit || cmd.ProcessState.ExitCode() != wantExit {
			t.Fatalf("unexpected fixture child refusal status; expected %d", wantExit)
		}
	}
	if mismatch || noData {
		var incomplete *CaptureIncompleteError
		if !errors.As(captureErr, &incomplete) || meta.Complete || len(stdout)+len(stderr) != 0 || release.writeUsed.Load() {
			t.Fatal("unreleased fixture exposed complete output or sent")
		}
		if mismatch {
			t.Log("actual child metadata refusal: original fd0 remained open, identity and flags unchanged")
		}
		return
	}
	wantOutput := ""
	if wantExit == 0 {
		wantOutput = fmt.Sprintf("wfcompute-fixed-gate-stdin-accepted-v1 %d %d %d\n", uint64(original.Dev), uint64(original.Ino), unix.O_RDONLY|unix.O_NONBLOCK)
	}
	wantMeta := OutputCaptureMetadata{Complete: true, StdoutOriginalSizeBytes: int64(len(wantOutput))}
	if captureErr != nil || meta != wantMeta || string(stdout) != wantOutput || len(stderr) != 0 ||
		release.writeUsed.Load() != (wantExit == 0) {
		t.Fatal("fixture receipt or independent EOF capture mismatch")
	}
}
