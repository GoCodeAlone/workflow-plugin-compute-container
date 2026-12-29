package container

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// payloadReleaseFrame is the closed, non-secret release protocol of a future
// trusted payload gate. Matching this frame is not authorization, a durable
// intent, or proof of payload execution. The caller must establish those
// separately. No raw workload input or engine options are represented here.
type payloadReleaseFrame struct {
	Nonce, PlanDigest, ObservationDigest string
}

const (
	payloadReleasePrefix    = "wfcompute-payload-release-v1"
	payloadReleaseDeadline  = 5 * time.Second
	payloadReleaseFrameSize = len(payloadReleasePrefix) + 3*(1+64) + 1
)

var (
	errPayloadReleaseRefused     = errors.New("payload release frame refused")
	errPayloadReleaseUnconfirmed = errors.New("payload release transport unconfirmed")
)

func payloadReleaseHex(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	var decoded [32]byte
	n, err := hex.Decode(decoded[:], []byte(value))
	return err == nil && n == len(decoded) && decoded != [32]byte{}
}

// releaseFrameBytes returns the only accepted wire representation. Fixed
// length, ASCII fields, spaces and a final LF: no trailing or optional fields.
func releaseFrameBytes(frame payloadReleaseFrame) ([]byte, error) {
	if !payloadReleaseHex(frame.Nonce) || !payloadReleaseHex(frame.PlanDigest) ||
		!payloadReleaseHex(frame.ObservationDigest) {
		return nil, errPayloadReleaseRefused
	}
	return []byte(payloadReleasePrefix + " " + frame.Nonce + " " + frame.PlanDigest +
		" " + frame.ObservationDigest + "\n"), nil
}

// decodePayloadReleaseFrame observes only canonical framing; it does not
// authenticate the source of an observation digest. Re-encoding through the
// existing serializer rejects any alternate delimiter or field spelling.
func decodePayloadReleaseFrame(raw []byte) (payloadReleaseFrame, error) {
	var zero payloadReleaseFrame
	if len(raw) != payloadReleaseFrameSize || raw[len(raw)-1] != '\n' {
		return zero, errPayloadReleaseRefused
	}
	parts := strings.Split(string(raw[:len(raw)-1]), " ")
	if len(parts) != 4 || parts[0] != payloadReleasePrefix {
		return zero, errPayloadReleaseRefused
	}
	frame := payloadReleaseFrame{Nonce: parts[1], PlanDigest: parts[2], ObservationDigest: parts[3]}
	want, err := releaseFrameBytes(frame)
	if err != nil || !bytes.Equal(want, raw) {
		return zero, errPayloadReleaseRefused
	}
	return frame, nil
}

// Share exact frame and observed EOF checks with the fixed Linux child
// receiver. The transport must independently observe EOF; a complete prefix
// or a caller assertion is not an authorization or an EOF observation.
func payloadReleaseFrameMatches(want, received []byte) bool {
	return bytes.Equal(want, received)
}

func payloadReleaseFrameAcceptedAtEOF(want, received []byte, observedEOF bool) bool {
	return observedEOF && payloadReleaseFrameMatches(want, received)
}

// ownedPayloadReleasePipe is an intentionally private, constructor-owned pipe
// for protocol qualification. It accepts no externally supplied descriptor or
// io.Reader. The future actual engine attachment must bind an equally owned
// and cancellable channel; this helper does not establish one in Podman.
type ownedPayloadReleasePipe struct {
	reader, writer      *os.File
	readUsed, writeUsed atomic.Bool
}

func newOwnedPayloadReleasePipe() (*ownedPayloadReleasePipe, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, errPayloadReleaseUnconfirmed
	}
	return &ownedPayloadReleasePipe{reader: reader, writer: writer}, nil
}

// close closes only the two immutably retained endpoints. Concurrent Close
// and an in-flight read/write are safe for os.File. It is never a grant or
// terminal cleanup decision.
func (p *ownedPayloadReleasePipe) close() {
	if p == nil {
		return
	}
	if p.reader != nil {
		_ = p.reader.Close()
	}
	if p.writer != nil {
		_ = p.writer.Close()
	}
}

func payloadPipeDeadline(ctx context.Context) (time.Time, bool) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, false
	}
	deadline := time.Now().Add(payloadReleaseDeadline)
	if caller, ok := ctx.Deadline(); ok && caller.Before(deadline) {
		deadline = caller
	}
	return deadline, true
}

// payloadReleaseBoundary is a private deterministic test checkpoint. The
// notification carries the actual cancellation callback's completion channel,
// after the full frame IO and callback registration. The ordinary wrappers
// always pass nil; even a test checkpoint cannot extend the fixed deadline.
type payloadReleaseBoundary struct {
	arrived chan<- <-chan struct{}
	proceed <-chan struct{}
}

func (b *payloadReleaseBoundary) wait(ctx context.Context, deadline time.Time, cancellationDone <-chan struct{}) bool {
	if b == nil {
		return true
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case b.arrived <- cancellationDone:
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
	select {
	case <-b.proceed:
		return ctx.Err() == nil
	case <-cancellationDone:
		// After arrival, only the actual callback completion can end
		// this cancellation checkpoint before the timer. Observing Done
		// alone could let deferred stop prevent the callback from running.
		return false
	case <-timer.C:
		return false
	}
}

// send makes at most one local write and closes the exact private write end.
// Success is only local transfer observation, never proof that the receiver
// accepted or executed. Any failed/ambiguous write or close is unconfirmed;
// an authorized payload might already have received the complete frame and
// clean EOF. Retain custody and do not replay.
func (p *ownedPayloadReleasePipe) send(ctx context.Context, frame payloadReleaseFrame) error {
	return p.sendAtBoundary(ctx, frame, nil)
}

func (p *ownedPayloadReleasePipe) sendAtBoundary(ctx context.Context, frame payloadReleaseFrame, boundary *payloadReleaseBoundary) error {
	if p == nil || p.reader == nil || p.writer == nil || !p.writeUsed.CompareAndSwap(false, true) {
		return errPayloadReleaseUnconfirmed
	}
	defer p.writer.Close()
	wire, err := releaseFrameBytes(frame)
	deadline, ok := payloadPipeDeadline(ctx)
	if err != nil || !ok || p.writer.SetWriteDeadline(deadline) != nil {
		return errPayloadReleaseUnconfirmed
	}
	cancelClosed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = p.writer.Close(); close(cancelClosed) })
	defer func() {
		if !stop() {
			<-cancelClosed
		}
	}()
	if ctx.Err() != nil {
		return errPayloadReleaseUnconfirmed
	}
	n, err := p.writer.Write(wire)
	if err != nil || n != len(wire) {
		return errPayloadReleaseUnconfirmed
	}
	if !boundary.wait(ctx, deadline, cancelClosed) {
		return errPayloadReleaseUnconfirmed
	}
	if err := p.writer.Close(); err != nil || ctx.Err() != nil {
		return errPayloadReleaseUnconfirmed
	}
	return nil
}

// receive accepts exactly one complete matching frame AND a clean observed
// EOF. A valid prefix, a partial frame, extra data/second frame, timeout,
// cancellation or non-EOF read error refuses. The fixed deadline covers both
// the frame and the EOF read. No arbitrary io.Reader cancellation assumption.
// Success is framing only. The final EOF/context observation is the framing
// linearization point; later cancellation is not retroactive. The future
// gate still rechecks current local controls before exec.
func (p *ownedPayloadReleasePipe) receive(ctx context.Context, expected payloadReleaseFrame) error {
	return p.receiveAtBoundary(ctx, expected, nil)
}

func (p *ownedPayloadReleasePipe) receiveAtBoundary(ctx context.Context, expected payloadReleaseFrame, boundary *payloadReleaseBoundary) error {
	if p == nil || p.reader == nil || p.writer == nil || !p.readUsed.CompareAndSwap(false, true) {
		return errPayloadReleaseRefused
	}
	defer p.reader.Close()
	wire, err := releaseFrameBytes(expected)
	deadline, ok := payloadPipeDeadline(ctx)
	if err != nil || !ok || p.reader.SetReadDeadline(deadline) != nil {
		return errPayloadReleaseRefused
	}
	cancelClosed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = p.reader.Close(); close(cancelClosed) })
	defer func() {
		if !stop() {
			<-cancelClosed
		}
	}()
	if ctx.Err() != nil {
		return errPayloadReleaseRefused
	}
	received := make([]byte, len(wire))
	if _, err := io.ReadFull(p.reader, received); err != nil || !payloadReleaseFrameMatches(wire, received) {
		return errPayloadReleaseRefused
	}
	if !boundary.wait(ctx, deadline, cancelClosed) {
		return errPayloadReleaseRefused
	}
	var extra [1]byte
	n, err := p.reader.Read(extra[:])
	if !payloadReleaseFrameAcceptedAtEOF(wire, received, n == 0 && err == io.EOF) || ctx.Err() != nil {
		return errPayloadReleaseRefused
	}
	return nil
}
