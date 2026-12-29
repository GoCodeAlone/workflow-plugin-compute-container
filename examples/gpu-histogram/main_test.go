package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunHistogram(t *testing.T) {
	pixels := []byte{0, 2, 2, 250, 253}
	var out bytes.Buffer
	// Exercise the command contract without touching a driver or GPU.
	synthetic := func(uuid string, in []byte) ([256]uint32, error) {
		if uuid != sampleUUID || !bytes.Equal(in, pixels) {
			t.Fatal("device assignment or input changed")
		}
		return [256]uint32{0: 1, 2: 2, 250: 1, 253: 1}, nil
	}
	if err := run([]string{"run", sampleUUID}, bytes.NewReader(pixels), &out, nil, synthetic); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != sampleResult(sampleUUID) {
		t.Fatalf("unexpected histogram: %s", got)
	}
	for _, tc := range []struct {
		name string
		args []string
		data []byte
	}{
		{"no assignment", []string{"run"}, pixels},
		{"ordinal", []string{"run", "0"}, pixels},
		{"multiple", []string{"run", sampleUUID, sampleUUID}, pixels},
		{"unsupported mode", []string{"cpu", sampleUUID}, pixels},
		{"empty", []string{"run", sampleUUID}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			err := run(tc.args, bytes.NewReader(tc.data), &out, nil, func(string, []byte) ([256]uint32, error) {
				t.Fatal("executed rejected request")
				return [256]uint32{}, nil
			})
			if err == nil || out.Len() != 0 {
				t.Fatal("expected refusal without output")
			}
		})
	}
}

func TestNoResultAfterDeviceFailure(t *testing.T) {
	for _, reason := range []string{"device mismatch", "unavailable", "launch", "synchronization", "cleanup"} {
		t.Run(reason, func(t *testing.T) {
			var out bytes.Buffer
			failure := errors.New(reason)
			err := run([]string{"run", sampleUUID}, strings.NewReader("x"), &out, nil, func(string, []byte) ([256]uint32, error) {
				return [256]uint32{'x': 1}, failure
			})
			if !errors.Is(err, failure) || out.Len() != 0 {
				t.Fatalf("expected failure without output, got %v, %q", err, out.String())
			}
		})
	}
}

func TestVerifyCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.json")
	valid := sampleResult(sampleUUID)
	for _, raw := range []string{valid, valid + "x", valid + strings.Repeat(" ", 8192)} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"verify", sampleUUID, path}, bytes.NewReader([]byte{0, 2, 2, 250, 253}), io.Discard, nil, nil)
		if (err == nil) != (raw == valid) {
			t.Fatalf("verification of %d bytes: %v", len(raw), err)
		}
	}
}

func TestImageInput(t *testing.T) {
	dir := t.TempDir()
	args := []string{"run", sampleUUID, "--image"}
	var out bytes.Buffer
	pixels := []byte{0, 2, 2, 250, 253}
	calls := 0
	execute := func(uuid string, in []byte) ([256]uint32, error) {
		calls++
		if uuid != sampleUUID || !bytes.Equal(in, pixels) {
			t.Fatal("expected only the image's input on the assigned device")
		}
		return [256]uint32{0: 1, 2: 2, 250: 1, 253: 1}, nil
	}
	if err := run(args, bytes.NewReader(pixels), &out, os.DirFS(dir), execute); err == nil || calls != 0 || out.Len() != 0 {
		t.Fatal("missing image input must not fall back to stdin")
	}
	if err := os.WriteFile(filepath.Join(dir, "pixels.raw"), pixels, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(args, strings.NewReader("unrelated"), &out, os.DirFS(dir), execute); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || out.String() != sampleResult(sampleUUID) {
		t.Fatal("expected one complete result for the image input")
	}
}

func TestRejectWrongTotal(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"run", sampleUUID}, strings.NewReader("x"), &out, nil, func(string, []byte) ([256]uint32, error) {
		return [256]uint32{0: 1, 1: ^uint32(0), 2: 1}, nil
	})
	if err == nil || out.Len() != 0 {
		t.Fatal("reported success with incorrect total that wraps to 1 in uint32")
	}
}
