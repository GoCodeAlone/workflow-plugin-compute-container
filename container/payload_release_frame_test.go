package container

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func fixtureReleaseFrame() payloadReleaseFrame {
	return payloadReleaseFrame{Nonce: strings.Repeat("a", 64), PlanDigest: strings.Repeat("b", 64), ObservationDigest: strings.Repeat("c", 64)}
}

func fixtureReleasePipe(t *testing.T) *ownedPayloadReleasePipe {
	t.Helper()
	p, err := newOwnedPayloadReleasePipe()
	if err != nil {
		t.Fatal("owned pipe unavailable")
	}
	t.Cleanup(p.close)
	return p
}

// The test writes only to its own private pipe; it does not start an engine,
// issue a grant or execute a payload. The raw negative inputs exercise the
// actual production receive framing, not a second parser.
func TestPayloadReleaseFrame(t *testing.T) {
	frame := fixtureReleaseFrame()
	wire, err := releaseFrameBytes(frame)
	if err != nil {
		t.Fatal(err)
	}
	want := "wfcompute-payload-release-v1 " + frame.Nonce + " " + frame.PlanDigest + " " + frame.ObservationDigest + "\n"
	if string(wire) != want {
		t.Fatal("release frame format drift")
	}
	for _, tc := range []struct {
		name, raw string
		pass      bool
	}{
		{"exact_clean_eof", want, true},
		{"empty_eof", "", false},
		{"partial_prefix", want[:20], false},
		{"missing_final_lf", want[:len(want)-1], false},
		{"wrong_version", strings.Replace(want, "release-v1", "release-v2", 1), false},
		{"wrong_schema", strings.Replace(want, "payload-release-v1", "payload-ready-v1", 1), false},
		{"wrong_nonce", strings.Replace(want, frame.Nonce, strings.Repeat("d", 64), 1), false},
		{"wrong_plan", strings.Replace(want, frame.PlanDigest, strings.Repeat("d", 64), 1), false},
		{"wrong_observation", strings.Replace(want, frame.ObservationDigest, strings.Repeat("d", 64), 1), false},
		{"uppercase_nonce", strings.Replace(want, frame.Nonce, strings.ToUpper(frame.Nonce), 1), false},
		{"nul_in_frame", strings.Replace(want, frame.Nonce, frame.Nonce[:63]+"\x00", 1), false},
		{"crlf", strings.TrimSuffix(want, "\n") + "\r\n", false},
		{"extra_space", strings.Replace(want, " ", "  ", 1), false},
		{"duplicate_frame", want + want, false},
		{"trailing_byte", want + "x", false},
		{"trailing_lf", want + "\n", false},
		{"trailing_space", want + " ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fixtureReleasePipe(t)
			if n, err := p.writer.Write([]byte(tc.raw)); err != nil || n != len(tc.raw) {
				t.Fatal("owned fixture write failed")
			}
			if err := p.writer.Close(); err != nil {
				t.Fatal("owned fixture close failed")
			}
			err := p.receive(t.Context(), frame)
			if tc.pass && err != nil || !tc.pass && !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("unexpected frame disposition")
			}
			if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("receiver allowed replay")
			}
		})
	}
	for _, tc := range []struct{ name, value string }{
		{"zero", strings.Repeat("0", 64)},
		{"short", "abc"},
		{"long", strings.Repeat("a", 65)},
		{"upper", strings.Repeat("A", 64)},
		{"invalid_hex", strings.Repeat("g", 64)},
	} {
		t.Run("invalid_nonce_"+tc.name, func(t *testing.T) {
			f := frame
			f.Nonce = tc.value
			if _, err := releaseFrameBytes(f); !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("invalid nonce accepted")
			}
		})
		t.Run("invalid_plan_"+tc.name, func(t *testing.T) {
			f := frame
			f.PlanDigest = tc.value
			if _, err := releaseFrameBytes(f); !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("invalid plan accepted")
			}
		})
		t.Run("invalid_observation_"+tc.name, func(t *testing.T) {
			f := frame
			f.ObservationDigest = tc.value
			if _, err := releaseFrameBytes(f); !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("invalid observation accepted")
			}
		})
	}
}

func TestOwnedPayloadReleasePipe(t *testing.T) {
	frame := fixtureReleaseFrame()
	wire, err := releaseFrameBytes(frame)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("one_send_one_receive", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if err := p.send(t.Context(), frame); err != nil {
			t.Fatal("local transfer failed")
		}
		if err := p.send(t.Context(), frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("sender allowed replay")
		}
		if err := p.receive(t.Context(), frame); err != nil {
			t.Fatal("valid frame and clean EOF refused")
		}
		if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("receiver allowed replay")
		}
	})
	t.Run("fragmented_matching_frame_clean_eof", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		for _, part := range [][]byte{wire[:20], wire[20:]} {
			if n, err := p.writer.Write(part); err != nil || n != len(part) {
				t.Fatal("owned fragmented fixture write failed")
			}
		}
		if err := p.writer.Close(); err != nil {
			t.Fatal("owned fragmented fixture close failed")
		}
		if err := p.receive(t.Context(), frame); err != nil {
			t.Fatal("matching fragmented frame refused")
		}
	})
	t.Run("bad_sender_frame_closes_without_valid_release", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		bad := frame
		bad.Nonce = ""
		if err := p.send(t.Context(), bad); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("invalid sender accepted")
		}
		if err := p.send(t.Context(), frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("invalid sender was replayed")
		}
		if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("empty EOF accepted")
		}
	})
	t.Run("wrong_expected_frame", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if err := p.send(t.Context(), frame); err != nil {
			t.Fatal("local transfer failed")
		}
		wrong := frame
		wrong.ObservationDigest = strings.Repeat("d", 64)
		if err := p.receive(t.Context(), wrong); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("wrong expected frame accepted")
		}
	})
	t.Run("complete_frame_without_eof", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if n, err := p.writer.Write(wire); err != nil || n != len(wire) {
			t.Fatal("owned fixture write failed")
		}
		// The write end intentionally remains open. A valid prefix must not
		// be accepted. The caller deadline is shorter than the default cap.
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- p.receive(ctx, frame) }()
		select {
		case err := <-result:
			if !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("complete prefix accepted without EOF")
			}
			callerDeadline, _ := ctx.Deadline()
			if time.Now().Before(callerDeadline) && ctx.Err() == nil {
				t.Fatal("no-EOF refusal before deadline")
			}
		case <-time.After(2 * time.Second):
			p.close()
			select {
			case <-result:
			case <-time.After(time.Second):
				t.Fatal("owned pipe read did not terminate")
			}
			t.Fatal("no-EOF deadline not bounded")
		}
	})
	t.Run("partial_open_pipe_cancellation", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if n, err := p.writer.Write(wire[:20]); err != nil || n != 20 {
			t.Fatal("owned fixture write failed")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- p.receive(ctx, frame) }()
		// Actual runtime call is observed entering its one-shot receive
		// boundary; cancellation cannot be treated as a clean EOF.
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for !p.readUsed.Load() {
			select {
			case <-tick.C:
			case <-deadline.C:
				cancel()
				p.close()
				select {
				case <-result:
				case <-time.After(time.Second):
					t.Fatal("owned pipe read did not terminate")
				}
				t.Fatal("receive did not enter")
			}
		}
		cancel()
		select {
		case err := <-result:
			if !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("canceled partial read accepted")
			}
		case <-time.After(2 * time.Second):
			p.close()
			select {
			case <-result:
			case <-time.After(time.Second):
				t.Fatal("owned pipe read did not terminate")
			}
			t.Fatal("owned pipe cancellation did not complete")
		}
	})
	t.Run("already_canceled_receiver", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if err := p.send(t.Context(), frame); err != nil {
			t.Fatal("local transfer failed")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := p.receive(ctx, frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("canceled receiver accepted")
		}
	})
	t.Run("already_canceled_sender", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := p.send(ctx, frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("canceled sender accepted")
		}
		if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("canceled sender produced a valid frame")
		}
	})
	t.Run("closed_reader_write_unconfirmed", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if err := p.reader.Close(); err != nil {
			t.Fatal("owned reader close failed")
		}
		if err := p.send(t.Context(), frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("closed peer treated as confirmed transfer")
		}
		if err := p.send(t.Context(), frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("unconfirmed transfer replayed")
		}
	})
	t.Run("closed_reader_refused", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if err := p.send(t.Context(), frame); err != nil {
			t.Fatal("local transfer failed")
		}
		if err := p.reader.Close(); err != nil {
			t.Fatal("owned reader close failed")
		}
		if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("closed reader accepted")
		}
	})
	t.Run("zero_and_nil_handles", func(t *testing.T) {
		for _, p := range []*ownedPayloadReleasePipe{nil, new(ownedPayloadReleasePipe)} {
			if p != nil {
				defer p.close()
			}
			if err := p.send(t.Context(), frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
				t.Fatal("unowned sender accepted")
			}
			if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
				t.Fatal("unowned reader accepted")
			}
		}
	})
	t.Run("nil_context", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if err := p.send(nil, frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("nil context sender accepted")
		}
		if err := p.receive(nil, frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("nil context receiver accepted")
		}
	})
	t.Run("shorter_caller_deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		got, ok := payloadPipeDeadline(ctx)
		want, _ := ctx.Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("caller deadline not retained")
		}
	})
}

func TestPayloadReleaseFrameActiveBoundaries(t *testing.T) {
	frame := fixtureReleaseFrame()
	wire, err := releaseFrameBytes(frame)
	if err != nil {
		t.Fatal(err)
	}
	awaitCallback := func(t *testing.T, arrived <-chan (<-chan struct{})) <-chan struct{} {
		t.Helper()
		select {
		case callback := <-arrived:
			if callback == nil {
				t.Fatal("missing actual callback")
			}
			return callback
		case <-time.After(2 * time.Second):
			t.Fatal("frame IO boundary not reached")
			return nil
		}
	}
	awaitCanceled := func(t *testing.T, callback <-chan struct{}) {
		t.Helper()
		select {
		case <-callback:
		case <-time.After(2 * time.Second):
			t.Fatal("owned cancellation callback did not close endpoint")
		}
	}
	awaitResult := func(t *testing.T, result <-chan error) error {
		t.Helper()
		select {
		case err := <-result:
			return err
		case <-time.After(2 * time.Second):
			t.Fatal("owned pipe operation did not join")
			return nil
		}
	}
	t.Run("cancel_after_complete_read_before_eof", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		if n, err := p.writer.Write(wire); err != nil || n != len(wire) {
			t.Fatal("owned fixture write failed")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		arrived := make(chan (<-chan struct{}), 1)
		proceed := make(chan struct{})
		defer close(proceed)
		result := make(chan error, 1)
		go func() {
			result <- p.receiveAtBoundary(ctx, frame, &payloadReleaseBoundary{arrived: arrived, proceed: proceed})
		}()
		callback := awaitCallback(t, arrived)
		// The full matching frame was actually read; the writer remains
		// open, and this is the registered AfterFunc's completion channel.
		cancel()
		awaitCanceled(t, callback)
		if err := awaitResult(t, result); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("manual cancellation before EOF accepted")
		}
		if err := p.receive(t.Context(), frame); !errors.Is(err, errPayloadReleaseRefused) {
			t.Fatal("canceled reader replayed")
		}
	})
	t.Run("cancel_after_full_write_receiver_can_accept_eof", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		senderCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		arrived := make(chan (<-chan struct{}), 1)
		proceed := make(chan struct{})
		defer close(proceed)
		result := make(chan error, 1)
		go func() {
			result <- p.sendAtBoundary(senderCtx, frame, &payloadReleaseBoundary{arrived: arrived, proceed: proceed})
		}()
		callback := awaitCallback(t, arrived)
		// The entire real write succeeded but the normal close is held.
		// Canceling closes that same writer through the actual callback.
		cancel()
		awaitCanceled(t, callback)
		if err := awaitResult(t, result); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("canceled post-write sender was reported confirmed")
		}
		// The independently live receiving context can observe matching
		// bytes plus clean EOF. This is framing, not payload execution.
		receiverCtx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if err := p.receive(receiverCtx, frame); err != nil {
			t.Fatal("receiver did not observe the already delivered frame and EOF")
		}
		if err := p.send(t.Context(), frame); !errors.Is(err, errPayloadReleaseUnconfirmed) {
			t.Fatal("uncertain sender replayed")
		}
	})
	t.Run("concurrent_one_sender_one_receiver", func(t *testing.T) {
		p := fixtureReleasePipe(t)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		checkPair := func(call func() error, refused error) {
			t.Helper()
			start := make(chan struct{})
			result := make(chan error, 2)
			for range 2 {
				go func() { <-start; result <- call() }()
			}
			close(start)
			passed, denied, unexpected := 0, 0, 0
			for pending := 2; pending > 0; {
				select {
				case err := <-result:
					pending--
					if err == nil {
						passed++
					} else if errors.Is(err, refused) {
						denied++
					} else {
						unexpected++
					}
				case <-ctx.Done():
					cancel()
					p.close()
					drain := time.NewTimer(time.Second)
					defer drain.Stop()
					for pending > 0 {
						select {
						case <-result:
							pending--
						case <-drain.C:
							t.Fatal("owned concurrent operations did not join after close")
						}
					}
					t.Fatal("owned concurrent operations exceeded deadline")
				}
			}
			if unexpected != 0 {
				t.Fatal("unexpected pair result")
			}
			if passed != 1 || denied != 1 {
				t.Fatal("one-shot concurrent CAS failed")
			}
		}
		checkPair(func() error { return p.send(ctx, frame) }, errPayloadReleaseUnconfirmed)
		checkPair(func() error { return p.receive(ctx, frame) }, errPayloadReleaseRefused)
	})
}
