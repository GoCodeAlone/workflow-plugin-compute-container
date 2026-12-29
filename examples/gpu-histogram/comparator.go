package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Each byte is one grayscale pixel. The limit also bounds every bin below 2^32.
const maxInputBytes = 16 << 20

type histogramResult struct {
	Backend     string      `json:"backend"`
	DeviceUUID  string      `json:"device_uuid"`
	InputSHA256 string      `json:"input_sha256"`
	Bins        [256]uint32 `json:"bins"`
}

func readPixels(r io.Reader) ([]byte, error) {
	pixels, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(pixels) == 0 || len(pixels) > maxInputBytes {
		return nil, errors.New("expected 1 to 16777216 grayscale pixels")
	}
	return pixels, nil
}

var devicePattern = regexp.MustCompile(`^GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validDeviceUUID(s string) bool {
	return devicePattern.MatchString(s) && s != "GPU-00000000-0000-0000-0000-000000000000"
}

// verifyResult compares complete stdout to a CPU reference computed from the
// original input. The caller must independently establish the assigned device
// and actual execution. A matching output alone cannot prove either.
func verifyResult(pixels []byte, expectedUUID string, raw []byte) error {
	if len(pixels) == 0 || len(pixels) > maxInputBytes || !validDeviceUUID(expectedUUID) {
		return errors.New("invalid histogram verification input")
	}
	want := histogramResult{
		Backend:     "cuda",
		DeviceUUID:  expectedUUID,
		InputSHA256: fmt.Sprintf("%x", sha256.Sum256(pixels)),
	}
	for _, pixel := range pixels {
		want.Bins[pixel]++
	}
	// Compare the exact wire representation, including the terminating LF.
	// Decoding into a Go array would silently pad or discard counts.
	var expected bytes.Buffer
	if err := json.NewEncoder(&expected).Encode(want); err != nil {
		return err
	}
	if !bytes.Equal(raw, expected.Bytes()) {
		return errors.New("histogram output differs from reference")
	}
	return nil
}
