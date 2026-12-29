//go:build linux

package container

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	gateStdinCapabilityMarker        = "WFCOMPUTE_OWNED_GATE_STDIN_CAPABILITY_FIXTURE"
	gateStdinCapabilityValue         = "v1"
	gateStdinCapabilityReceipt       = "wfcompute-owned-gate-stdin-capability-v1"
	gateStdinDeadlineUnsupportedExit = 40
	gateStdinCapabilitySetupExit     = 41
)

func gateStdinCapabilityChildArgs() []string {
	return []string{"-test.run=^TestOwnedGateChildStdinCapability$", "-test.count=1"}
}

// This fixed test-binary child examines only its inherited stdin. Neither
// branch reads any input, emits READY, accepts a release or runs a payload.
func runGateStdinCapabilityChild() {
	var st unix.Stat_t
	if unix.Fstat(0, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		os.Exit(gateStdinCapabilitySetupExit)
	}
	flags, err := unix.FcntlInt(0, unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		os.Exit(gateStdinCapabilitySetupExit)
	}
	status, code := "supported", 0
	err = os.Stdin.SetReadDeadline(time.Now().Add(time.Second))
	switch {
	case err == nil:
		if os.Stdin.SetReadDeadline(time.Time{}) != nil {
			os.Exit(gateStdinCapabilitySetupExit)
		}
	case errors.Is(err, os.ErrNoDeadline):
		status, code = "unsupported", gateStdinDeadlineUnsupportedExit
	default:
		os.Exit(gateStdinCapabilitySetupExit)
	}
	if _, err := fmt.Fprintf(os.Stdout, "%s %d %d %d %s\n", gateStdinCapabilityReceipt, uint64(st.Dev), uint64(st.Ino), flags, status); err != nil {
		os.Exit(gateStdinCapabilitySetupExit)
	}
	os.Exit(code)
}

func TestOwnedGateChildStdinCapability(t *testing.T) {
	if marker := os.Getenv(gateStdinCapabilityMarker); marker != "" {
		if marker != gateStdinCapabilityValue || !slices.Equal(os.Args[1:], gateStdinCapabilityChildArgs()) {
			t.Fatal("invalid capability child invocation")
		}
		runGateStdinCapabilityChild()
		return
	}
	// A dedicated test-owned pipe, not a workload input. The writer stays
	// open until the direct child has returned; no byte is ever sent.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal("owned capability pipe unavailable")
	}
	defer reader.Close()
	defer writer.Close()
	raw, err := reader.SyscallConn()
	if err != nil {
		t.Fatal("owned capability descriptor unavailable")
	}
	var original unix.Stat_t
	var statErr error
	// Control avoids calling File.Fd ourselves and changing pollability
	// before the real os/exec transfer.
	if err := raw.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &original) }); err != nil || statErr != nil || original.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatal("owned capability pipe identity unavailable")
	}
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) {
		t.Fatal("fixed test executable unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	capture := &processCapture{limit: 512}
	deadline, _ := ctx.Deadline()
	var outputReaders, outputWriters [2]*os.File
	for i := range outputReaders {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal("owned capability output pipe unavailable")
		}
		outputReaders[i], outputWriters[i] = r, w
		defer r.Close()
		defer w.Close()
		if r.SetReadDeadline(deadline) != nil {
			t.Fatal("owned capability output deadline unavailable")
		}
	}
	// Explicitly own both output reads. An expected nonzero child exit
	// must not hide an os/exec copier error or forced-close result.
	cancelDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		for _, r := range outputReaders {
			_ = r.Close()
		}
		close(cancelDone)
	})
	defer func() {
		if !stop() {
			<-cancelDone
		}
	}()
	cmd := exec.CommandContext(ctx, executable, gateStdinCapabilityChildArgs()...)
	cmd.Env = []string{gateStdinCapabilityMarker + "=" + gateStdinCapabilityValue}
	cmd.Stdin = reader
	cmd.Stdout = outputWriters[0]
	cmd.Stderr = outputWriters[1]
	cmd.WaitDelay = processPipeWait
	if err := cmd.Start(); err != nil {
		t.Fatal("fixed capability child failed to start")
	}
	// There is exactly one owned child. Drop local copies of the child
	// ends after Start, then always Wait even if one close fails.
	closeErr := reader.Close()
	for _, w := range outputWriters {
		closeErr = errors.Join(closeErr, w.Close())
	}
	drained := make(chan error, 2)
	for i, r := range outputReaders {
		go func() {
			_, err := io.Copy(processCaptureWriter{capture: capture, stream: i}, r)
			drained <- err
		}()
	}
	if closeErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	// A nil copy result is the independent clean EOF observation for
	// each owned reader. Join both, even on a known unsupported exit.
	// The reader deadlines and exact cancel closure bound the reads;
	// the outer Go test watchdog bounds any defect before the next case.
	var drainErr error
	for range 2 {
		drainErr = errors.Join(drainErr, <-drained)
	}
	writerErr := writer.Close()
	if closeErr != nil || writerErr != nil || drainErr != nil || ctx.Err() != nil ||
		errors.Is(waitErr, exec.ErrWaitDelay) || cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
		t.Fatal("capability child direct wait, output EOF or owned closure unconfirmed")
	}
	out, stderr, meta := capture.result(true)
	if meta.StdoutTruncated || meta.StderrTruncated || len(stderr) != 0 ||
		meta.StdoutOriginalSizeBytes != int64(len(out)) || meta.StderrOriginalSizeBytes != 0 {
		t.Fatal("capability child receipt capture invalid")
	}
	fields := strings.Fields(string(out))
	if len(fields) != 5 || fields[0] != gateStdinCapabilityReceipt {
		t.Fatal("capability child receipt missing or malformed")
	}
	dev, devErr := strconv.ParseUint(fields[1], 10, 64)
	ino, inoErr := strconv.ParseUint(fields[2], 10, 64)
	flags, flagErr := strconv.Atoi(fields[3])
	status := fields[4]
	if devErr != nil || inoErr != nil || flagErr != nil || flags < 0 ||
		dev != uint64(original.Dev) || ino != uint64(original.Ino) ||
		flags&unix.O_ACCMODE != unix.O_RDONLY ||
		string(out) != fmt.Sprintf("%s %d %d %d %s\n", gateStdinCapabilityReceipt, dev, ino, flags, status) {
		t.Fatal("capability child descriptor identity or receipt mismatch")
	}
	switch status {
	case "supported":
		if waitErr != nil || cmd.ProcessState.ExitCode() != 0 {
			t.Fatal("supported deadline status not confirmed")
		}
	case "unsupported":
		var exited *exec.ExitError
		if !errors.As(waitErr, &exited) || exited.ExitCode() != gateStdinDeadlineUnsupportedExit ||
			cmd.ProcessState.ExitCode() != gateStdinDeadlineUnsupportedExit {
			t.Fatal("unsupported deadline status not confirmed")
		}
	default:
		t.Fatal("unknown capability status")
	}
	// A PASS is exact characterization of one of two distinct outcomes,
	// not proof of actual read timeout, gate EOF or payload admission.
	t.Logf("inherited stdin capability: deadline=%s nonblocking=%t flags=%d", status, flags&unix.O_NONBLOCK != 0, flags)
}
