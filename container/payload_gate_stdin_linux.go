//go:build linux

package container

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

var (
	errFixedGateStdinIdentity = errors.New("fixed gate stdin identity refused")
	errFixedGateStdinDeadline = errors.New("fixed gate stdin deadline")
	errFixedGateStdinCustody  = errors.New("fixed gate stdin custody unconfirmed")
)

// No public caller can opt into this child role. The eventual immutable
// trusted gate must establish its own role and independent attachment
// custody; this private discriminator is not authorization.
type fixedGateStdinRole uint8

const fixedGateTrustedChild fixedGateStdinRole = 1

type fixedGateStdinIdentity struct{ dev, ino uint64 }

// Only this dedicated child can acquire fd0 once. No caller-supplied
// descriptor, general reader or second os.File owner is accepted.
var fixedGateStdinAcquired atomic.Bool

type fixedGateStdinReceiver struct {
	stdin        *os.File
	identity     fixedGateStdinIdentity
	flags        int
	ctx          context.Context
	deadline     time.Time
	wire         []byte
	used, closed atomic.Bool
}

func fixedGateStdinFacts() (fixedGateStdinIdentity, int, error) {
	var st unix.Stat_t
	if unix.Fstat(0, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return fixedGateStdinIdentity{}, 0, errFixedGateStdinIdentity
	}
	flags, err := unix.FcntlInt(0, unix.F_GETFL, 0)
	if err != nil {
		return fixedGateStdinIdentity{}, 0, errFixedGateStdinIdentity
	}
	return fixedGateStdinIdentity{dev: uint64(st.Dev), ino: uint64(st.Ino)}, flags, nil
}

func acquireFixedGateStdin(ctx context.Context, role fixedGateStdinRole, expected fixedGateStdinIdentity, frame payloadReleaseFrame) (*fixedGateStdinReceiver, error) {
	if role != fixedGateTrustedChild || expected.ino == 0 || ctx == nil || ctx.Err() != nil {
		return nil, errFixedGateStdinIdentity
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errFixedGateStdinIdentity
	}
	wire, err := releaseFrameBytes(frame)
	deadline, ok := payloadPipeDeadline(ctx)
	if err != nil || !ok {
		return nil, errFixedGateStdinIdentity
	}
	// Validate the existing, unique Go stdin owner without File.Fd(),
	// which could restore blocking mode. Do not open or close anything
	// on a preflight refusal.
	stdin := os.Stdin
	if stdin == nil {
		return nil, errFixedGateStdinIdentity
	}
	raw, err := stdin.SyscallConn()
	if err != nil {
		return nil, errFixedGateStdinIdentity
	}
	fixed := false
	if err := raw.Control(func(fd uintptr) { fixed = fd == 0 }); err != nil || !fixed {
		return nil, errFixedGateStdinIdentity
	}
	identity, flags, err := fixedGateStdinFacts()
	if err != nil || identity != expected || flags != unix.O_RDONLY || ctx.Err() != nil ||
		!time.Now().Before(deadline) || !fixedGateStdinAcquired.CompareAndSwap(false, true) {
		return nil, errFixedGateStdinIdentity
	}
	// The trusted role transfers exclusive usage of this description
	// before Start. The parent may briefly retain its local duplicate
	// until closing it, but must not read, mutate or call Fd on it.
	p := &fixedGateStdinReceiver{stdin: stdin, identity: identity, ctx: ctx, deadline: deadline, wire: wire}
	if err := unix.SetNonblock(0, true); err != nil {
		return nil, errors.Join(errFixedGateStdinCustody, p.close())
	}
	after, flags, err := fixedGateStdinFacts()
	if err != nil || after != identity || flags != unix.O_NONBLOCK|unix.O_RDONLY ||
		ctx.Err() != nil || !time.Now().Before(deadline) {
		return nil, errors.Join(errFixedGateStdinCustody, p.close())
	}
	p.flags = flags
	return p, nil
}

// Close only the one already validated stdin owner, exactly once. No other
// goroutine closes raw fd0 while ppoll/read is using it. A preflight failure
// never obtains this handle and cannot close unrelated stdin.
func (p *fixedGateStdinReceiver) close() error {
	if p == nil || p.stdin == nil || !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	if err := p.stdin.Close(); err != nil {
		return errFixedGateStdinCustody
	}
	return nil
}

func (p *fixedGateStdinReceiver) remaining() (time.Duration, error) {
	left := time.Until(p.deadline)
	if left <= 0 {
		return 0, errFixedGateStdinDeadline
	}
	if p.ctx.Err() != nil {
		return 0, errPayloadReleaseRefused
	}
	return left, nil
}

// readChunk moves only into the supplied bounded buffer, on fixed fd0.
// HUP is a wakeup to read, not EOF; only an actual zero read establishes
// that fact. Retry interruption/would-block only within the same deadline.
func (p *fixedGateStdinReceiver) readChunk(buf []byte) (int, error) {
	for {
		left, err := p.remaining()
		if err != nil {
			return 0, err
		}
		fds := [1]unix.PollFd{{Fd: 0, Events: unix.POLLIN}}
		ts := unix.NsecToTimespec(left.Nanoseconds())
		n, err := unix.Ppoll(fds[:], &ts, nil)
		if _, checkErr := p.remaining(); checkErr != nil {
			return 0, checkErr
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, errPayloadReleaseRefused
		}
		if n == 0 {
			continue
		}
		if n != 1 {
			return 0, errPayloadReleaseRefused
		}
		events := fds[0].Revents
		allowed := int16(unix.POLLIN | unix.POLLHUP)
		if events == 0 || events&^allowed != 0 {
			return 0, errPayloadReleaseRefused
		}
		if _, checkErr := p.remaining(); checkErr != nil {
			return 0, checkErr
		}
		n, err = unix.Read(0, buf)
		if _, checkErr := p.remaining(); checkErr != nil {
			return 0, checkErr
		}
		if err != nil && n > 0 {
			return 0, errPayloadReleaseRefused
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			if events&unix.POLLHUP != 0 {
				return 0, errPayloadReleaseRefused
			}
			continue
		}
		if err != nil || n < 0 || n > len(buf) {
			return 0, errPayloadReleaseRefused
		}
		return n, nil
	}
}

// receive accepts exactly one matching full frame and actual read(0)=0.
// The gate still must independently recheck trusted local controls after
// this framing observation before an actual exec. This method is not an
// authorization, release decision or proof of execution.
func (p *fixedGateStdinReceiver) receive() (result error) {
	if p == nil || p.stdin == nil || p.closed.Load() || !p.used.CompareAndSwap(false, true) {
		return errPayloadReleaseRefused
	}
	defer func() { result = errors.Join(result, p.close()) }()
	received := make([]byte, len(p.wire))
	for off := 0; off < len(received); {
		n, err := p.readChunk(received[off:])
		if err != nil {
			return err
		}
		if n == 0 {
			return errPayloadReleaseRefused
		}
		off += n
	}
	if !payloadReleaseFrameMatches(p.wire, received) {
		return errPayloadReleaseRefused
	}
	var extra [1]byte
	n, err := p.readChunk(extra[:])
	if err != nil {
		return err
	}
	if !payloadReleaseFrameAcceptedAtEOF(p.wire, received, n == 0) {
		return errPayloadReleaseRefused
	}
	if _, err := p.remaining(); err != nil {
		return err
	}
	return nil
}
