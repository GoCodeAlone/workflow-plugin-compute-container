package container

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const payloadReadyPrefix = "wfcompute-payload-ready-v1"

var (
	errGateReadyRefused     = errors.New("owned gate readiness refused")
	errGateEarlyOutput      = errors.New("owned gate output before transfer observation")
	errGateEarlyEOF         = errors.New("owned gate stream ended before transfer observation")
	errGateOutputIncomplete = errors.New("owned gate output incomplete")
)

// ownedGateOutput is the private output side of a future trusted pre-payload
// session. It owns exactly two created pipes and reuses processCapture. It
// does not start a process, send a release, establish authority or certify
// payload execution. A future owner must bind the child writer duplicates
// and close its local copies after Start. The ordinary runner is unchanged.
type ownedGateOutput struct {
	readers, writers                             [2]*os.File
	ctx                                          context.Context
	cancel                                       context.CancelFunc
	stop                                         func() bool
	cancelDone                                   chan struct{}
	ready                                        chan error
	drained                                      chan error
	capture                                      *processCapture
	mu                                           sync.Mutex
	readyObserved, readyTaken, transferAttempted bool
	failure                                      error
	awaitUsed, finishUsed                        atomic.Bool
}

func newOwnedGateOutput(ctx context.Context, nonce, plan string, limit int64) (*ownedGateOutput, error) {
	if ctx == nil || ctx.Err() != nil || !payloadReleaseHex(nonce) || !payloadReleaseHex(plan) ||
		limit <= 0 || limit > defaultProcessOutputLimit {
		return nil, errGateReadyRefused
	}
	end, bounded := ctx.Deadline()
	gateEnd, ok := payloadPipeDeadline(ctx)
	if !bounded || !ok {
		return nil, errGateReadyRefused
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &ownedGateOutput{ctx: ctx, cancel: cancel, cancelDone: make(chan struct{}),
		ready: make(chan error, 1), drained: make(chan error, 2), capture: &processCapture{limit: limit}}
	for i := range p.readers {
		r, w, err := os.Pipe()
		if err != nil {
			p.closeFiles()
			cancel()
			return nil, errGateReadyRefused
		}
		p.readers[i], p.writers[i] = r, w
		if r.SetReadDeadline(end) != nil {
			p.closeFiles()
			cancel()
			return nil, errGateReadyRefused
		}
	}
	if p.readers[0].SetReadDeadline(gateEnd) != nil {
		p.closeFiles()
		cancel()
		return nil, errGateReadyRefused
	}
	p.stop = context.AfterFunc(ctx, func() { p.closeFiles(); close(p.cancelDone) })
	want := []byte(payloadReadyPrefix + " " + nonce + " " + plan + "\n")
	go func() { p.drained <- p.readStdout(want, gateEnd, end) }()
	go func() { p.drained <- p.drain(1) }()
	return p, nil
}

func (p *ownedGateOutput) closeFiles() {
	for i := range p.readers {
		if p.readers[i] != nil {
			_ = p.readers[i].Close()
		}
		if p.writers[i] != nil {
			_ = p.writers[i].Close()
		}
	}
}

func (p *ownedGateOutput) fail(err error) error {
	p.mu.Lock()
	if p.failure == nil {
		p.failure = err
	}
	p.mu.Unlock()
	p.cancel()
	return err
}

func (p *ownedGateOutput) readStdout(want []byte, gateEnd, end time.Time) error {
	got := make([]byte, len(want))
	// The exact read never consumes subsequent bytes. The same owned
	// reader then drains stdout without scanning for or stripping a second
	// prefix. READY is not EOF.
	if _, err := io.ReadFull(p.readers[0], got); err != nil || !bytes.Equal(got, want) ||
		p.readers[0].SetReadDeadline(end) != nil || p.ctx.Err() != nil || !time.Now().Before(gateEnd) {
		p.ready <- errGateReadyRefused
		return p.fail(errGateReadyRefused)
	}
	p.mu.Lock()
	ok := p.failure == nil && p.ctx.Err() == nil
	p.readyObserved = ok
	p.mu.Unlock()
	if !ok {
		p.ready <- errGateReadyRefused
		return p.fail(errGateReadyRefused)
	}
	p.ready <- nil
	return p.drain(0)
}

func (p *ownedGateOutput) awaitReady() error {
	if p == nil || p.ctx == nil || !p.awaitUsed.CompareAndSwap(false, true) {
		return errGateReadyRefused
	}
	select {
	case err := <-p.ready:
		p.mu.Lock()
		ok := err == nil && p.readyObserved && p.failure == nil && p.ctx.Err() == nil
		p.readyTaken = ok
		p.mu.Unlock()
		if ok {
			return nil
		}
	case <-p.ctx.Done():
	}
	return errGateReadyRefused
}

// observeTransferAttempt is a local capture boundary only. It neither writes
// the release nor authorizes it. The eventual trusted caller must already
// have a committed one-release decision/intent before invoking it, then
// perform its separately owned release and retain custody on uncertainty.
// The ordering of bytes not yet observed by these readers is not inferred.
func (p *ownedGateOutput) observeTransferAttempt() error {
	if p == nil || p.ctx == nil {
		return errGateReadyRefused
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.readyTaken || p.failure != nil || p.ctx.Err() != nil || p.transferAttempted {
		return errGateReadyRefused
	}
	p.transferAttempted = true
	return nil
}

func (p *ownedGateOutput) drain(stream int) error {
	var buf [4096]byte
	for {
		n, readErr := p.readers[stream].Read(buf[:])
		p.mu.Lock()
		var failure error
		switch {
		case p.ctx.Err() != nil || p.failure != nil:
			failure = errGateOutputIncomplete
		case n > 0 && !p.transferAttempted:
			failure = errGateEarlyOutput
		case readErr == io.EOF && !p.transferAttempted:
			failure = errGateEarlyEOF
		case readErr != nil && readErr != io.EOF:
			failure = errGateOutputIncomplete
		}
		if failure != nil && p.failure == nil {
			p.failure = failure
		}
		if failure == nil && n > 0 {
			_, _ = (processCaptureWriter{capture: p.capture, stream: stream}).Write(buf[:n])
		}
		p.mu.Unlock()
		if failure != nil {
			p.cancel()
			return failure
		}
		if readErr == io.EOF {
			return nil
		}
	}
}

// finish joins both actual owned reader operations. The caller must close
// its child writer copies after Start, and cancel on abort. The context's
// required absolute deadline closes every owned endpoint even if a peer
// retains a writer. Successful output is provisional transport capture only,
// not proof that the release or payload succeeded.
func (p *ownedGateOutput) finish() ([]byte, []byte, OutputCaptureMetadata, error) {
	if p == nil || p.ctx == nil || !p.finishUsed.CompareAndSwap(false, true) {
		return nil, nil, OutputCaptureMetadata{}, errGateOutputIncomplete
	}
	defer p.cancel()
	defer p.closeFiles()
	complete := true
	for range 2 {
		if err := <-p.drained; err != nil {
			complete = false
		}
	}
	if !p.stop() {
		<-p.cancelDone
	}
	p.mu.Lock()
	complete = complete && p.transferAttempted && p.failure == nil && p.ctx.Err() == nil
	cause := p.failure
	p.mu.Unlock()
	out, stderr, meta := p.capture.result(complete)
	if !complete {
		return nil, nil, meta, &CaptureIncompleteError{Metadata: meta, Cause: errors.Join(errGateOutputIncomplete, cause)}
	}
	if meta.StdoutTruncated || meta.StderrTruncated {
		return nil, nil, meta, &OutputLimitError{Metadata: meta}
	}
	return out, stderr, meta, nil
}
