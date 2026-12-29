package container

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func newGateOutputFixture(t *testing.T, limit int64) *ownedGateOutput {
	t.Helper()
	frame := fixtureReleaseFrame()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	p, err := newOwnedGateOutput(ctx, frame.Nonce, frame.PlanDigest, limit)
	if err != nil {
		cancel()
		t.Fatal("owned output unavailable")
	}
	t.Cleanup(func() {
		cancel()
		if !p.finishUsed.Load() {
			_, _, _, _ = p.finish()
		}
	})
	return p
}

func gateOutputReady(t *testing.T, p *ownedGateOutput) string {
	t.Helper()
	frame := fixtureReleaseFrame()
	ready := payloadReadyPrefix + " " + frame.Nonce + " " + frame.PlanDigest + "\n"
	if err := sessionWrite(p.writers[0], ready[:1]); err != nil {
		t.Fatal("prefix write")
	}
	if err := sessionWrite(p.writers[0], ready[1:]); err != nil {
		t.Fatal("prefix tail write")
	}
	// Both writers are still open. No EOF or terminal result is required
	// to observe this exact prefix.
	if err := p.awaitReady(); err != nil {
		t.Fatal("live READY refused")
	}
	return ready
}

func closeGateOutputWriters(t *testing.T, p *ownedGateOutput) {
	t.Helper()
	for _, w := range p.writers {
		if err := w.Close(); err != nil {
			t.Fatal("owned writer close")
		}
	}
}

func assertGateOutputIncomplete(t *testing.T, p *ownedGateOutput, cause error) {
	t.Helper()
	out, stderr, meta, err := p.finish()
	var incomplete *CaptureIncompleteError
	if !errors.As(err, &incomplete) || !errors.Is(err, cause) || meta.Complete ||
		incomplete.Metadata != meta || len(out)+len(stderr) != 0 {
		t.Fatal("incomplete transport exposed a positive result")
	}
}

func TestOwnedReadyOutputLifecycle(t *testing.T) {
	t.Run("live_ready_then_same_reader_capture", func(t *testing.T) {
		p := newGateOutputFixture(t, 512)
		if p.observeTransferAttempt() == nil {
			t.Fatal("transfer observation before READY")
		}
		ready := gateOutputReady(t, p)
		if p.awaitReady() == nil {
			t.Fatal("READY replay")
		}
		if err := p.observeTransferAttempt(); err != nil {
			t.Fatal(err)
		}
		if p.observeTransferAttempt() == nil {
			t.Fatal("transfer observation replay")
		}
		// After the local observation boundary, READY-looking payload is
		// preserved as data and is not interpreted as a second prefix.
		stdout := ready + "payload\n"
		stderr := "diagnostic\n"
		if sessionWrite(p.writers[0], stdout) != nil || sessionWrite(p.writers[1], stderr) != nil {
			t.Fatal("owned output write")
		}
		closeGateOutputWriters(t, p)
		out, diag, meta, err := p.finish()
		want := OutputCaptureMetadata{Complete: true, StdoutOriginalSizeBytes: int64(len(stdout)), StderrOriginalSizeBytes: int64(len(stderr))}
		if err != nil || meta != want || string(out) != stdout || string(diag) != stderr {
			t.Fatal("prefix counted, payload bytes lost, or incomplete capture")
		}
		if _, _, _, err := p.finish(); err == nil {
			t.Fatal("capture finalization replay")
		}
	})
	t.Run("empty_payload_after_observation", func(t *testing.T) {
		p := newGateOutputFixture(t, 512)
		gateOutputReady(t, p)
		if err := p.observeTransferAttempt(); err != nil {
			t.Fatal(err)
		}
		closeGateOutputWriters(t, p)
		out, diag, meta, err := p.finish()
		if err != nil || meta != (OutputCaptureMetadata{Complete: true}) || len(out)+len(diag) != 0 {
			t.Fatal("prefix incorrectly counted as empty payload output")
		}
	})
	t.Run("wrong_prefix_refuses", func(t *testing.T) {
		p := newGateOutputFixture(t, 512)
		frame := fixtureReleaseFrame()
		wire := payloadReadyPrefix + " " + strings.Repeat("d", 64) + " " + frame.PlanDigest + "\n"
		if sessionWrite(p.writers[0], wire) != nil {
			t.Fatal("fixture write")
		}
		if !errors.Is(p.awaitReady(), errGateReadyRefused) || p.observeTransferAttempt() == nil {
			t.Fatal("wrong prefix admitted")
		}
		assertGateOutputIncomplete(t, p, errGateReadyRefused)
	})
	for _, tc := range []struct {
		name   string
		stream int
	}{
		{"extra_stdout_before_observation", 0},
		{"stderr_before_observation", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newGateOutputFixture(t, 512)
			gateOutputReady(t, p)
			if sessionWrite(p.writers[tc.stream], "private-fixture-control") != nil {
				t.Fatal("fixture write")
			}
			// The actual output reader must observe the offending bytes
			// and cancel while transfer observation is still withheld.
			<-p.ctx.Done()
			if p.observeTransferAttempt() == nil {
				t.Fatal("early output admitted")
			}
			assertGateOutputIncomplete(t, p, errGateEarlyOutput)
		})
	}
	t.Run("eof_before_observation", func(t *testing.T) {
		p := newGateOutputFixture(t, 512)
		gateOutputReady(t, p)
		if err := p.writers[0].Close(); err != nil {
			t.Fatal(err)
		}
		<-p.ctx.Done()
		if p.observeTransferAttempt() == nil {
			t.Fatal("early EOF admitted")
		}
		assertGateOutputIncomplete(t, p, errGateEarlyEOF)
	})
	t.Run("cancel_with_partial_ready", func(t *testing.T) {
		p := newGateOutputFixture(t, 512)
		if sessionWrite(p.writers[0], payloadReadyPrefix[:5]) != nil {
			t.Fatal("fixture write")
		}
		p.cancel()
		<-p.cancelDone
		if p.awaitReady() == nil || p.observeTransferAttempt() == nil {
			t.Fatal("canceled prefix admitted")
		}
		assertGateOutputIncomplete(t, p, errGateOutputIncomplete)
	})
	t.Run("retained_writer_canceled", func(t *testing.T) {
		p := newGateOutputFixture(t, 512)
		gateOutputReady(t, p)
		if err := p.observeTransferAttempt(); err != nil {
			t.Fatal(err)
		}
		if sessionWrite(p.writers[0], "provisional") != nil {
			t.Fatal("fixture write")
		}
		if err := p.writers[1].Close(); err != nil {
			t.Fatal(err)
		}
		// stdout remains open. Cancellation must close the owned ends,
		// join the drains, and withhold a complete result.
		p.cancel()
		<-p.cancelDone
		assertGateOutputIncomplete(t, p, errGateOutputIncomplete)
	})
	t.Run("aggregate_limit_refuses_even_complete_capture", func(t *testing.T) {
		p := newGateOutputFixture(t, 8)
		gateOutputReady(t, p)
		if err := p.observeTransferAttempt(); err != nil {
			t.Fatal(err)
		}
		if sessionWrite(p.writers[0], "123456") != nil || sessionWrite(p.writers[1], "abcdef") != nil {
			t.Fatal("fixture write")
		}
		closeGateOutputWriters(t, p)
		out, diag, meta, err := p.finish()
		var limited *OutputLimitError
		want := OutputCaptureMetadata{Complete: true, StdoutOriginalSizeBytes: 6, StderrOriginalSizeBytes: 6, StdoutTruncated: true, StderrTruncated: true}
		if !errors.As(err, &limited) || limited.Metadata != want || meta != want || len(out)+len(diag) != 0 {
			t.Fatal("over-limit capture incorrectly exposed or counted prefix")
		}
	})
	t.Run("absolute_deadline_with_open_ready_stream", func(t *testing.T) {
		frame := fixtureReleaseFrame()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		p, err := newOwnedGateOutput(ctx, frame.Nonce, frame.PlanDigest, 512)
		if err != nil {
			t.Fatal("owned output unavailable")
		}
		t.Cleanup(func() {
			cancel()
			if !p.finishUsed.Load() {
				_, _, _, _ = p.finish()
			}
		})
		// No bytes and no EOF: only the actual absolute deadline may
		// terminate this READY observation.
		if p.awaitReady() == nil || time.Now().Before(deadline) || p.observeTransferAttempt() == nil {
			t.Fatal("open READY stream did not enforce its deadline")
		}
		assertGateOutputIncomplete(t, p, errGateOutputIncomplete)
	})
	t.Run("constructor_refuses_unbounded_or_invalid", func(t *testing.T) {
		frame := fixtureReleaseFrame()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		for _, tc := range []struct {
			ctx         context.Context
			nonce, plan string
			limit       int64
		}{
			{nil, frame.Nonce, frame.PlanDigest, 8},
			{context.Background(), frame.Nonce, frame.PlanDigest, 8},
			{ctx, "", frame.PlanDigest, 8},
			{ctx, frame.Nonce, strings.Repeat("0", 64), 8},
			{ctx, frame.Nonce, frame.PlanDigest, 0},
			{ctx, frame.Nonce, frame.PlanDigest, defaultProcessOutputLimit + 1},
		} {
			p, err := newOwnedGateOutput(tc.ctx, tc.nonce, tc.plan, tc.limit)
			if p != nil {
				p.cancel()
				_, _, _, _ = p.finish()
				t.Fatal("invalid owned output allocated")
			}
			if !errors.Is(err, errGateReadyRefused) {
				t.Fatal("invalid owned output not refused")
			}
		}
	})
}
