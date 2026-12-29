package container

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// Cooperative in-process owners only. A READY prefix and a local transfer
// are neither a grant nor evidence of an engine, workload, or GPU.
type sessionPipeFixture struct {
	ctx     context.Context
	release *ownedPayloadReleasePipe
	r, w    [2]*os.File
	done    chan struct{}
	pending int
}

func newSessionPipeFixture(t *testing.T) *sessionPipeFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), payloadReleaseDeadline)
	s := &sessionPipeFixture{ctx: ctx, release: fixtureReleasePipe(t), done: make(chan struct{}, 5)}
	t.Cleanup(func() {
		cancel()
		s.release.close()
		for i := range s.r {
			if s.r[i] != nil {
				_ = s.r[i].Close()
			}
			if s.w[i] != nil {
				_ = s.w[i].Close()
			}
		}
		watch := time.NewTimer(time.Second)
		defer watch.Stop()
		for s.pending > 0 {
			select {
			case <-s.done:
				s.pending--
			case <-watch.C:
				t.Fatalf("%d pipe owners did not join", s.pending)
			}
		}
	})
	deadline, _ := ctx.Deadline()
	for i := range s.r {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		s.r[i], s.w[i] = r, w
		if r.SetReadDeadline(deadline) != nil || w.SetWriteDeadline(deadline) != nil {
			t.Fatal("cannot bound output pipe")
		}
	}
	if s.release.writer.SetWriteDeadline(deadline) != nil || s.release.reader.SetReadDeadline(deadline) != nil {
		t.Fatal("cannot bound release pipe")
	}
	return s
}

// Only the parent starts owners. Each has one buffered result and one
// completion, so even a failed assertion can close the pipes and join.
func sessionTask[T any](s *sessionPipeFixture, fn func() T) <-chan T {
	result := make(chan T, 1)
	s.pending++
	go func() {
		defer func() { s.done <- struct{}{} }()
		result <- fn()
	}()
	return result
}

func sessionWait[T any](t *testing.T, s *sessionPipeFixture, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		if s.ctx.Err() != nil {
			t.Fatal("session expired")
		}
		return v
	case <-s.ctx.Done():
		t.Fatal("session watchdog expired")
		var zero T
		return zero
	}
}

func sessionWrite(w *os.File, data string) error {
	n, err := io.WriteString(w, data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// The parent waits for this callback's completion when deliberately
// canceling an active endpoint. The owner joins it on every return path.
func sessionCloseOnCancel(ctx context.Context, f *os.File) (<-chan struct{}, func()) {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = f.Close()
		close(done)
	})
	return done, func() {
		if !stop() {
			<-done
		}
	}
}

var (
	errSessionReady = errors.New("fixture READY refused")
	errSessionEarly = errors.New("fixture output before transfer")
)

// Read the first byte separately to allow a deterministic fragmentation
// barrier. Neither read consumes the following workload stream.
func sessionReady(r *bufio.Reader, frame payloadReleaseFrame, first func()) error {
	if !payloadReleaseHex(frame.Nonce) || !payloadReleaseHex(frame.PlanDigest) {
		return errSessionReady
	}
	want := "wfcompute-payload-ready-v1 " + frame.Nonce + " " + frame.PlanDigest + "\n"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got[:1]); err != nil {
		return err
	}
	first()
	if _, err := io.ReadFull(r, got[1:]); err != nil {
		return err
	}
	if string(got) != want {
		return errSessionReady
	}
	return nil
}

// Observe only bytes actually read before the local transfer barrier.
// This is not an ordering or attribution guarantee between the streams.
func sessionDrain(r *bufio.Reader, dst processCaptureWriter, transfer <-chan struct{}, afterWrite func(int)) error {
	var buf [256]byte
	for {
		n, err := r.Read(buf[:])
		if n > 0 {
			select {
			case <-transfer:
				if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
					return writeErr
				}
				if afterWrite != nil {
					afterWrite(n)
				}
			default:
				return errSessionEarly
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func TestOwnedPayloadSessionPipeFixture(t *testing.T) {
	for _, name := range []string{
		"matched_fragmented_ready_stdout_open",
		"buffered_reader_preserves_following_bytes",
		"matched_release_actual_peer_eof_and_output",
		"wrong_ready_schema",
		"wrong_ready_nonce",
		"wrong_ready_plan",
		"zero_ready_nonce",
		"uppercase_ready",
		"missing_ready_lf",
		"leading_ready_bytes",
		"short_ready_eof",
		"ready_open_partial_deadline",
		"ready_cancel_active_callback",
		"early_positive_extra_stdout_refuses",
		"early_positive_stderr_refuses_no_raw_diagnostic",
		"postrelease_ready_text_is_workload",
		"wrong_host_receipt_fixture_binding_refuses",
		"independent_observer_fixture_refusal_zero_release",
		"release_partial_eof_refuses_peer",
		"release_complete_no_eof_refuses_peer",
		"release_trailer_refuses_peer",
		"release_duplicate_refuses_peer",
		"release_sender_unconfirmed_peer_may_accept",
		"concurrent_one_release_owned_one_winner",
		"output_limit_excludes_control_frame",
		"missing_peer_terminal_or_output_eof_unknown",
		"cancel_before_release_joins_owned_only",
	} {
		t.Run(name, func(t *testing.T) {
			checkSessionPipe(t, name)
		})
	}
}

func checkSessionPipe(t *testing.T, name string) {
	t.Helper()
	s := newSessionPipeFixture(t)
	frame := fixtureReleaseFrame()
	ready := "wfcompute-payload-ready-v1 " + frame.Nonce + " " + frame.PlanDigest + "\n"
	release, err := releaseFrameBytes(frame)
	if err != nil {
		t.Fatal(err)
	}
	capture := &processCapture{limit: 512}
	if name == "output_limit_excludes_control_frame" {
		capture.limit = 8
	}
	if name == "buffered_reader_preserves_following_bytes" {
		// Isolated parser control. Guarantee the suffix is already buffered.
		const suffix = "after-ready"
		if sessionWrite(s.w[0], ready+suffix) != nil || s.w[0].Close() != nil {
			t.Fatal("buffer fixture write")
		}
		r := bufio.NewReaderSize(s.r[0], 256)
		if _, err := r.Peek(len(ready) + len(suffix)); err != nil {
			t.Fatal(err)
		}
		if sessionReady(r, frame, func() {}) != nil || r.Buffered() != len(suffix) {
			t.Fatal("prefix consumed buffered output")
		}
		if _, err := io.Copy(processCaptureWriter{capture: capture}, r); err != nil {
			t.Fatal(err)
		}
		out, _, m := capture.result(false)
		if string(out) != suffix || m.StdoutOriginalSizeBytes != int64(len(suffix)) || s.release.writeUsed.Load() {
			t.Fatal("buffered bytes lost or control counted")
		}
		return
	}

	prefix := ready
	var wantReady error
	switch name {
	case "wrong_ready_schema":
		prefix = strings.Replace(ready, "-v1 ", "-v2 ", 1)
		wantReady = errSessionReady
	case "wrong_ready_nonce":
		prefix = strings.Replace(ready, frame.Nonce, strings.Repeat("d", 64), 1)
		wantReady = errSessionReady
	case "wrong_ready_plan":
		prefix = strings.Replace(ready, frame.PlanDigest, strings.Repeat("e", 64), 1)
		wantReady = errSessionReady
	case "zero_ready_nonce":
		prefix = strings.Replace(ready, frame.Nonce, strings.Repeat("0", 64), 1)
		wantReady = errSessionReady
	case "uppercase_ready":
		prefix = strings.Replace(ready, frame.Nonce, strings.ToUpper(frame.Nonce), 1)
		wantReady = errSessionReady
	case "missing_ready_lf":
		prefix, wantReady = strings.TrimSuffix(ready, "\n"), io.ErrUnexpectedEOF
	case "leading_ready_bytes":
		prefix, wantReady = "!"+ready, errSessionReady
	case "short_ready_eof":
		prefix, wantReady = ready[:9], io.ErrUnexpectedEOF
	case "ready_open_partial_deadline":
		prefix, wantReady = ready[:1], os.ErrDeadlineExceeded
	case "ready_cancel_active_callback":
		prefix, wantReady = ready[:1], os.ErrClosed
	}

	// Start both drain owners before the peer. The stdout owner retains
	// the same reader across READY and all subsequent output.
	readCtx, cancelRead := context.WithCancel(s.ctx)
	defer cancelRead()
	first := make(chan (<-chan struct{}), 1)
	rest := make(chan struct{})
	parsed := make(chan error, 1)
	transfer := make(chan struct{})
	outText, errText := "fixture-stdout", "fixture-stderr"
	if name == "postrelease_ready_text_is_workload" {
		outText = ready
	}
	missingEOF := name == "missing_peer_terminal_or_output_eof_unknown"
	captured := make(chan struct{})
	deadline, _ := s.ctx.Deadline()
	shortenRead := func() {
		until := time.Now().Add(time.Second)
		if !until.Before(deadline) {
			t.Fatal("insufficient time for bounded read control")
		}
		if err := s.r[0].SetReadDeadline(until); err != nil {
			t.Fatal(err)
		}
	}
	stdout := sessionTask(s, func() error {
		closed, join := sessionCloseOnCancel(readCtx, s.r[0])
		defer join()
		r := bufio.NewReaderSize(s.r[0], 256)
		err := sessionReady(r, frame, func() { first <- closed })
		parsed <- err
		if err != nil {
			return err
		}
		var afterWrite func(int)
		if missingEOF {
			left := len(outText)
			afterWrite = func(n int) {
				left -= n
				if left == 0 {
					close(captured)
				}
			}
		}
		return sessionDrain(r, processCaptureWriter{capture: capture}, transfer, afterWrite)
	})
	stderr := sessionTask(s, func() error {
		_, join := sessionCloseOnCancel(s.ctx, s.r[1])
		defer join()
		return sessionDrain(bufio.NewReaderSize(s.r[1], 256), processCaptureWriter{capture: capture, stream: 1}, transfer, nil)
	})

	const diagnostic = "private-fixture-diagnostic"
	holdingStdout := make(chan struct{})
	hold := make(chan struct{})
	beforeReceive := make(chan struct{})
	peerCtx := s.ctx
	var eofBoundary *payloadReleaseBoundary
	var eofDeadline time.Time
	if name == "release_complete_no_eof_refuses_peer" {
		var stop context.CancelFunc
		peerCtx, stop = context.WithTimeout(s.ctx, time.Second)
		defer stop()
		eofDeadline, _ = peerCtx.Deadline()
	}
	arrived := make(chan (<-chan struct{}), 1)
	proceed := make(chan struct{})
	if name == "release_complete_no_eof_refuses_peer" {
		eofBoundary = &payloadReleaseBoundary{arrived: arrived, proceed: proceed}
	}

	// A peer transport failure cannot count as a successful refusal.
	type peerResult struct {
		ioErr, receiveErr error
		received, emitted bool
		returned          time.Time
	}
	peer := sessionTask(s, func() (res peerResult) {
		out, diag := s.w[0], s.w[1]
		defer func() {
			if out != nil {
				res.ioErr = errors.Join(res.ioErr, out.Close())
			}
			if diag != nil {
				res.ioErr = errors.Join(res.ioErr, diag.Close())
			}
		}()
		if res.ioErr = sessionWrite(out, prefix[:1]); res.ioErr != nil {
			return res
		}
		select {
		case <-rest:
		case <-s.ctx.Done():
			res.ioErr = s.ctx.Err()
			return res
		}
		if len(prefix) > 1 {
			if res.ioErr = sessionWrite(out, prefix[1:]); res.ioErr != nil {
				return res
			}
		}
		switch name {
		case "missing_ready_lf", "short_ready_eof":
			res.ioErr = out.Close()
			out = nil
		case "early_positive_extra_stdout_refuses":
			res.ioErr = sessionWrite(out, diagnostic)
		case "early_positive_stderr_refuses_no_raw_diagnostic":
			res.ioErr = sessionWrite(diag, diagnostic)
		}
		if res.ioErr != nil {
			return res
		}
		close(beforeReceive)
		if eofBoundary != nil {
			res.receiveErr = s.release.receiveAtBoundary(peerCtx, frame, eofBoundary)
			res.returned = time.Now()
		} else {
			res.receiveErr = s.release.receive(peerCtx, frame)
		}
		if res.receiveErr != nil {
			return res
		}
		res.received = true
		if out == nil {
			res.ioErr = io.ErrClosedPipe
			return res
		}
		if res.ioErr = sessionWrite(out, outText); res.ioErr == nil {
			res.ioErr = sessionWrite(diag, errText)
		}
		res.emitted = res.ioErr == nil
		if missingEOF && res.emitted {
			res.ioErr = diag.Close()
			diag = nil
			close(holdingStdout)
			select {
			case <-hold:
			case <-s.ctx.Done():
				res.ioErr = s.ctx.Err()
			}
		}
		return res
	})

	callback := sessionWait(t, s, first)
	close(rest)
	sessionWait(t, s, beforeReceive)
	if name == "ready_open_partial_deadline" {
		shortenRead()
	}
	if name == "ready_cancel_active_callback" {
		cancelRead()
		sessionWait(t, s, callback)
	}
	readyErr := sessionWait(t, s, parsed)
	if !errors.Is(readyErr, wantReady) {
		t.Fatalf("unexpected READY result: %v", readyErr)
	}
	// The peer is unable to finish a valid exchange while we hold the
	// release writer. No timing observation is used as permission to send.
	var outErr, diagErr error
	earlyOut := name == "early_positive_extra_stdout_refuses"
	earlyDiag := name == "early_positive_stderr_refuses_no_raw_diagnostic"
	if earlyOut {
		outErr = sessionWait(t, s, stdout)
	}
	if earlyDiag {
		diagErr = sessionWait(t, s, stderr)
	}
	if earlyOut && outErr != errSessionEarly || earlyDiag && diagErr != errSessionEarly {
		t.Fatal("missing positive pre-transfer observation")
	}
	observations := 0
	observe := func() (string, bool) {
		observations++
		if name == "wrong_host_receipt_fixture_binding_refuses" {
			return strings.Repeat("d", 64), true
		}
		return frame.ObservationDigest, name != "independent_observer_fixture_refusal_zero_release"
	}
	// Observation here is just a local sentinel. There is no canonical
	// writer, assignment or external effect in this fixture.
	permitted := readyErr == nil && outErr == nil && diagErr == nil
	if permitted {
		digest, ok := observe()
		permitted = ok && digest == frame.ObservationDigest
	}
	wantObservations := 1
	if wantReady != nil || earlyOut || earlyDiag {
		wantObservations = 0
	}
	if observations != wantObservations {
		t.Fatal("unexpected observer count")
	}
	cancelBefore := name == "cancel_before_release_joins_owned_only"
	noSend := wantReady != nil || earlyOut || earlyDiag || cancelBefore ||
		name == "wrong_host_receipt_fixture_binding_refuses" || name == "independent_observer_fixture_refusal_zero_release"
	if permitted != (!noSend || cancelBefore) {
		t.Fatal("unexpected local transfer decision")
	}

	badRelease := false
	confirmed := false
	switch {
	case cancelBefore:
		checkSessionAbort(t, s)
	case !permitted:
		if err := s.release.writer.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		close(transfer)
		switch name {
		case "release_partial_eof_refuses_peer", "release_complete_no_eof_refuses_peer",
			"release_trailer_refuses_peer", "release_duplicate_refuses_peer":
			badRelease = true
			wire := string(release)
			switch name {
			case "release_partial_eof_refuses_peer":
				wire = wire[:12]
			case "release_trailer_refuses_peer":
				wire += "!"
			case "release_duplicate_refuses_peer":
				wire += wire
			}
			if err := sessionWrite(s.release.writer, wire); err != nil {
				t.Fatal(err)
			}
			if eofBoundary != nil {
				// Confirm the entire frame was read while the writer is
				// still held, then allow the real bounded EOF read.
				sessionWait(t, s, arrived)
				if peerCtx.Err() != nil {
					t.Fatal("expired before EOF checkpoint")
				}
				close(proceed)
			} else if err := s.release.writer.Close(); err != nil {
				t.Fatal(err)
			}
		case "release_sender_unconfirmed_peer_may_accept":
			sendCtx, cancel := context.WithCancel(s.ctx)
			defer cancel()
			sender := sessionTask(s, func() error {
				return s.release.sendAtBoundary(sendCtx, frame, &payloadReleaseBoundary{arrived: arrived, proceed: proceed})
			})
			closed := sessionWait(t, s, arrived)
			cancel()
			sessionWait(t, s, closed)
			if !errors.Is(sessionWait(t, s, sender), errPayloadReleaseUnconfirmed) {
				t.Fatal("canceled full write was confirmed")
			}
		case "concurrent_one_release_owned_one_winner":
			start := make(chan struct{})
			staged := make(chan struct{}, 2)
			send := func() error {
				staged <- struct{}{}
				select {
				case <-start:
					return s.release.send(s.ctx, frame)
				case <-s.ctx.Done():
					return s.ctx.Err()
				}
			}
			a, b := sessionTask(s, send), sessionTask(s, send)
			sessionWait(t, s, staged)
			sessionWait(t, s, staged)
			close(start)
			x, y := sessionWait(t, s, a), sessionWait(t, s, b)
			if !(x == nil && errors.Is(y, errPayloadReleaseUnconfirmed) || y == nil && errors.Is(x, errPayloadReleaseUnconfirmed)) {
				t.Fatal("expected exactly one confirmed sender")
			}
			confirmed = true
		default:
			if err := s.release.send(s.ctx, frame); err != nil {
				t.Fatal(err)
			}
			confirmed = true
		}
	}

	if missingEOF {
		// Both sentinels have been written and only stdout is held.
		// Observe actual capture before bounding the missing EOF.
		sessionWait(t, s, holdingStdout)
		sessionWait(t, s, captured)
		diagErr = sessionWait(t, s, stderr)
		out, diag, partial := capture.result(false)
		if diagErr != nil || partial.Complete || string(out) != outText || string(diag) != errText ||
			partial.StdoutOriginalSizeBytes != int64(len(outText)) || partial.StderrOriginalSizeBytes != int64(len(errText)) {
			t.Fatal("missing provisional output before held EOF")
		}
		shortenRead()
		outErr = sessionWait(t, s, stdout)
		if !errors.Is(outErr, os.ErrDeadlineExceeded) {
			t.Fatal("held writer did not cause a read deadline")
		}
		close(hold)
	}
	result := sessionWait(t, s, peer)
	if result.ioErr != nil {
		t.Fatalf("peer transport failed: %v", result.ioErr)
	}
	if eofBoundary != nil {
		if result.returned.Before(eofDeadline) || s.release.writer.Close() != nil {
			t.Fatal("incomplete EOF control did not reach its deadline")
		}
	}
	if !earlyOut && !missingEOF {
		outErr = sessionWait(t, s, stdout)
	}
	if !earlyDiag && !missingEOF {
		diagErr = sessionWait(t, s, stderr)
	}
	if !earlyOut && !missingEOF && !errors.Is(outErr, wantReady) || !earlyDiag && diagErr != nil {
		t.Fatal("unexpected stream termination")
	}
	if s.release.writeUsed.Load() != (!noSend && !badRelease) || !s.release.readUsed.Load() {
		t.Fatal("unexpected release endpoint use")
	}
	complete := confirmed && result.received && result.emitted && outErr == nil && diagErr == nil
	out, diag, meta := capture.result(complete)
	if noSend || badRelease {
		if !errors.Is(result.receiveErr, errPayloadReleaseRefused) || result.emitted || meta.Complete ||
			meta.StdoutOriginalSizeBytes != 0 || meta.StderrOriginalSizeBytes != 0 || len(out)+len(diag) != 0 {
			t.Fatal("refused exchange yielded output or acceptance")
		}
		return
	}
	if result.receiveErr != nil || !result.received || !result.emitted {
		t.Fatal("peer did not independently accept the release and write both streams")
	}
	if !errors.Is(s.release.send(s.ctx, frame), errPayloadReleaseUnconfirmed) ||
		!errors.Is(s.release.receive(s.ctx, frame), errPayloadReleaseRefused) {
		t.Fatal("release replayed")
	}
	if missingEOF {
		if meta.Complete {
			t.Fatal("incomplete drain treated as complete")
		}
		return
	}
	// A canceled sender can leave observable bytes without establishing
	// a confirmed transfer. Inspect those bytes only as fixture data.
	want := OutputCaptureMetadata{Complete: name != "release_sender_unconfirmed_peer_may_accept", StdoutOriginalSizeBytes: int64(len(outText)), StderrOriginalSizeBytes: int64(len(errText))}
	if name == "output_limit_excludes_control_frame" {
		outText, errText = outText[len(outText)-4:], errText[len(errText)-4:]
		want.StdoutTruncated, want.StderrTruncated = true, true
	}
	if meta != want || string(out) != outText || string(diag) != errText {
		t.Fatal("unexpected captured streams, counts or rolling tails")
	}
}

// An unrelated open pipe remains usable after the owned release callback.
func checkSessionAbort(t *testing.T, s *sessionPipeFixture) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	deadline, _ := s.ctx.Deadline()
	if r.SetReadDeadline(deadline) != nil || w.SetWriteDeadline(deadline) != nil {
		t.Fatal("cannot bound sentinel")
	}
	ctx, cancel := context.WithCancel(s.ctx)
	closed, join := sessionCloseOnCancel(ctx, s.release.writer)
	defer join()
	cancel()
	sessionWait(t, s, closed)
	var b [1]byte
	if sessionWrite(w, "S") != nil {
		t.Fatal("unrelated writer closed")
	}
	if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != 'S' {
		t.Fatal("unrelated reader disturbed")
	}
}
