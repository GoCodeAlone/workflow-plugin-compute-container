//go:build linux

package container

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

const lateGateFixtureMarker = "WFCOMPUTE_LATE_GATE_FIXTURE"

func lateGateFixtureArgs() []string {
	return []string{"-test.run=^TestLateBoundFixedGateStdinReceiver$", "-test.count=1"}
}

func lateGateFixtureCases() []string {
	return []string{
		"matched_first_late_digest",
		"matched_distinct_late_digest",
		"wrong_known_nonce",
		"wrong_known_plan",
		"zero_observation",
		"uppercase_observation",
		"nonhex_observation",
		"partial_frame",
		"trailing_byte",
		"complete_without_eof",
		"withheld_decision",
	}
}

func runLateGateFixtureChild() {
	name := os.Getenv(fixedGateChildCase)
	dev, devOK := fixedGateChildIdentityEnv(fixedGateChildDev)
	ino, inoOK := fixedGateChildIdentityEnv(fixedGateChildIno)
	if !devOK || !inoOK || !slices.Contains(lateGateFixtureCases(), name) {
		os.Exit(fixedGateChildSetupExit)
	}
	expected := fixedGateStdinIdentity{dev: dev, ino: ino}
	before, flags, err := fixedGateStdinFacts()
	if err != nil || before != expected || flags != unix.O_RDONLY {
		os.Exit(fixedGateChildSetupExit)
	}
	duration := payloadReleaseDeadline
	if name == "complete_without_eof" || name == "withheld_decision" {
		duration = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	session := fixtureReleaseFrame()
	// Only the nonce/plan are supplied to this receiver. No expected
	// observation digest exists before READY, even in this fixture.
	p, err := acquireLateBoundFixedGateStdin(ctx, fixedGateTrustedChild, expected, session.Nonce, session.PlanDigest)
	if err != nil || p == nil || p.identity != before || p.flags != unix.O_RDONLY|unix.O_NONBLOCK {
		os.Exit(fixedGateChildSetupExit)
	}
	if _, err := fmt.Fprint(os.Stdout, payloadReadyPrefix+" "+session.Nonce+" "+session.PlanDigest+"\n"); err != nil {
		_ = p.close()
		os.Exit(fixedGateChildSetupExit)
	}
	frame, err := p.receiveLateBound()
	_, closedErr := unix.FcntlInt(0, unix.F_GETFL, 0)
	again, againErr := p.receiveLateBound()
	if errors.Is(err, errFixedGateStdinCustody) || !p.closed.Load() ||
		!errors.Is(closedErr, unix.EBADF) || again != (payloadReleaseFrame{}) ||
		!errors.Is(againErr, errPayloadReleaseRefused) {
		os.Exit(fixedGateChildCustodyExit)
	}
	if err != nil && frame != (payloadReleaseFrame{}) {
		os.Exit(fixedGateChildCustodyExit)
	}
	switch {
	case err == nil:
		// A nonsecret observation receipt, never a grant or payload.
		if _, err := fmt.Fprint(os.Stdout, "wfcompute-late-frame-observed-v1 "+frame.ObservationDigest+"\n"); err != nil {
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

func TestLateBoundFixedGateStdinReceiver(t *testing.T) {
	if marker := os.Getenv(lateGateFixtureMarker); marker != "" {
		if marker != "v1" || !slices.Equal(os.Args[1:], lateGateFixtureArgs()) {
			t.Fatal("invalid late gate fixture invocation")
		}
		runLateGateFixtureChild()
		return
	}
	seen := map[string]bool{}
	for _, name := range lateGateFixtureCases() {
		t.Run(name, func(t *testing.T) {
			digest := checkLateGateFixture(t, name)
			if strings.HasPrefix(name, "matched_") {
				if !payloadReleaseHex(digest) || seen[digest] {
					t.Fatal("distinct later observation not demonstrated")
				}
				seen[digest] = true
			}
		})
	}
}

func checkLateGateFixture(t *testing.T, name string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	frame := fixtureReleaseFrame()
	release, err := newOwnedPayloadReleasePipe()
	if err != nil {
		t.Fatal("late fixture release pipe unavailable")
	}
	defer release.close()
	raw, err := release.reader.SyscallConn()
	if err != nil {
		t.Fatal("late fixture reader identity unavailable")
	}
	var original unix.Stat_t
	var statErr error
	if err := raw.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &original) }); err != nil || statErr != nil || original.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatal("late fixture pipe identity unavailable")
	}
	out, err := newOwnedGateOutput(ctx, frame.Nonce, frame.PlanDigest, 512)
	if err != nil {
		t.Fatal("late fixture outputs unavailable")
	}
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) {
		cancel()
		_, _, _, _ = out.finish()
		t.Fatal("late fixture executable unavailable")
	}
	cmd := exec.CommandContext(ctx, executable, lateGateFixtureArgs()...)
	cmd.Env = []string{
		lateGateFixtureMarker + "=v1",
		fixedGateChildCase + "=" + name,
		fixedGateChildDev + "=" + strconv.FormatUint(uint64(original.Dev), 10),
		fixedGateChildIno + "=" + strconv.FormatUint(uint64(original.Ino), 10),
	}
	// Exclusive use of the same read description transfers before
	// Start. No parent read, mutation or Fd call thereafter.
	cmd.Stdin = release.reader
	cmd.Stdout = out.writers[0]
	cmd.Stderr = out.writers[1]
	cmd.WaitDelay = processPipeWait
	started, waited := false, false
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
		t.Fatal("late fixture child start failed")
	}
	started = true
	if err := errors.Join(release.reader.Close(), out.writers[0].Close(), out.writers[1].Close()); err != nil {
		t.Fatal("late fixture endpoint transfer unconfirmed")
	}
	if err := out.awaitReady(); err != nil {
		t.Fatal("late fixture did not arm before parent observation")
	}
	// The only possible writes occur after actual READY. Generate fresh
	// nonsecret observation bytes now; never pass them in child env/args.
	// This models timing, not canonical observation or authorization.
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil || random == [32]byte{} {
		t.Fatal("late fixture observation generation failed")
	}
	digest := hex.EncodeToString(random[:])
	if digest == frame.ObservationDigest {
		t.Fatal("late fixture observation accidentally matched old fixed digest")
	}
	frame.ObservationDigest = digest
	held := name == "complete_without_eof"
	withheld := name == "withheld_decision"
	matched := strings.HasPrefix(name, "matched_")
	writerClosed := false
	if !withheld {
		if err := out.observeTransferAttempt(); err != nil {
			t.Fatal(err)
		}
		if matched {
			if err := release.send(ctx, frame); err != nil {
				t.Fatal("late fixture send unconfirmed")
			}
			writerClosed = true
		} else {
			wireBytes, err := releaseFrameBytes(frame)
			if err != nil {
				t.Fatal("late fixture serialization failed")
			}
			wire := string(wireBytes)
			switch name {
			case "wrong_known_nonce":
				wire = strings.Replace(wire, frame.Nonce, strings.Repeat("d", 64), 1)
			case "wrong_known_plan":
				wire = strings.Replace(wire, frame.PlanDigest, strings.Repeat("e", 64), 1)
			case "zero_observation":
				wire = wire[:len(wire)-65] + strings.Repeat("0", 64) + "\n"
			case "uppercase_observation":
				wire = wire[:len(wire)-65] + strings.Repeat("A", 64) + "\n"
			case "nonhex_observation":
				wire = wire[:len(wire)-65] + strings.Repeat("g", 64) + "\n"
			case "partial_frame":
				wire = wire[:len(wire)-10]
			case "trailing_byte":
				wire += "!"
			}
			if sessionWrite(release.writer, wire) != nil {
				t.Fatal("late fixture negative write failed")
			}
			if !held {
				if release.writer.Close() != nil {
					t.Fatal("late fixture writer close failed")
				}
				writerClosed = true
			}
		}
	}
	// Held/no-send writer remains open until actual child termination.
	// A parent timeout is not counted as child-observed refusal.
	waitErr := cmd.Wait()
	waited = true
	if !writerClosed && release.writer.Close() != nil {
		t.Fatal("late fixture writer closure failed")
	}
	if ctx.Err() != nil || errors.Is(waitErr, exec.ErrWaitDelay) || cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
		t.Fatal("late fixture direct child termination unconfirmed")
	}
	wantExit := fixedGateChildRefusedExit
	switch {
	case matched:
		wantExit = 0
	case held || withheld:
		wantExit = fixedGateChildDeadlineExit
	}
	if wantExit == 0 {
		if waitErr != nil || cmd.ProcessState.ExitCode() != 0 {
			t.Fatal("late fixture did not accept complete actual EOF")
		}
	} else {
		var exited *exec.ExitError
		if !errors.As(waitErr, &exited) || exited.ExitCode() != wantExit || cmd.ProcessState.ExitCode() != wantExit {
			t.Fatalf("late fixture did not establish exact refusal status %d", wantExit)
		}
	}
	stdout, stderr, meta, captureErr := out.finish()
	if withheld {
		var incomplete *CaptureIncompleteError
		if !errors.As(captureErr, &incomplete) || meta.Complete || len(stdout)+len(stderr) != 0 || release.writeUsed.Load() {
			t.Fatal("withheld fixture exposed complete acceptance or sent")
		}
		return ""
	}
	wantOutput := ""
	if matched {
		wantOutput = "wfcompute-late-frame-observed-v1 " + digest + "\n"
	}
	wantMeta := OutputCaptureMetadata{Complete: true, StdoutOriginalSizeBytes: int64(len(wantOutput))}
	if captureErr != nil || meta != wantMeta || string(stdout) != wantOutput || len(stderr) != 0 || release.writeUsed.Load() != matched {
		t.Fatal("late fixture exact receipt or independent EOF mismatch")
	}
	if matched {
		return digest
	}
	return ""
}
