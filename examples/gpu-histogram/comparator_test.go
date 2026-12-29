package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadPixels(t *testing.T) {
	for _, n := range []int{0, 1, maxInputBytes, maxInputBytes + 1} {
		pixels := bytes.Repeat([]byte{255}, n)
		got, err := readPixels(bytes.NewReader(pixels))
		if n == 0 || n > maxInputBytes {
			if err == nil || got != nil {
				t.Fatalf("accepted %d bytes", n)
			}
		} else if err != nil || !bytes.Equal(got, pixels) {
			t.Fatalf("read %d of %d bytes: %v", len(got), n, err)
		}
	}
	broken := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if got, err := readPixels(broken); err == nil || got != nil {
		t.Fatal("accepted partial input after a read error")
	}
}

const sampleUUID = "GPU-12345678-90ab-cdef-1234-567890abcdef"

// Hand-counted sample. The two trailing zero bins exercise array truncation.
func sampleResult(uuid string) string {
	const digest = "2c32de5c9345723da53d7c42b455ec3f62db97f844223ce95dd3e924748b687d"
	return `{"backend":"cuda","device_uuid":"` + uuid + `","input_sha256":"` + digest +
		`","bins":[1,0,2,` + strings.Repeat("0,", 247) + "1,0,0,1,0,0]}\n"
}

func TestVerifyResult(t *testing.T) {
	pixels := []byte{0, 2, 2, 250, 253}
	valid := sampleResult(sampleUUID)
	if err := verifyResult(pixels, sampleUUID, []byte(valid)); err != nil {
		t.Fatal(err)
	}
	// Identical counts from a different image cannot authenticate its input.
	if verifyResult([]byte{2, 2, 0, 250, 253}, sampleUUID, []byte(valid)) == nil {
		t.Fatal("accepted a different image with identical counts")
	}
	for name, bad := range map[string]string{
		"CPU":            strings.Replace(valid, "cuda", "cpu", 1),
		"other device":   strings.Replace(valid, "GPU-1", "GPU-2", 1),
		"shifted counts": strings.Replace(valid, "[1,0,2", "[0,1,2", 1),
		"short array":    strings.Replace(valid, ",0]", "]", 1),
		"long array":     strings.Replace(valid, ",0]", ",0,0]", 1),
		"null count":     strings.Replace(valid, ",0]", ",null]", 1),
		"duplicate key":  strings.Replace(valid, "{", `{"backend":"cpu",`, 1),
		"extra field":    strings.Replace(valid, "{", `{"proof":true,`, 1),
		"missing LF":     strings.TrimSuffix(valid, "\n"),
		"extra output":   valid + valid,
	} {
		t.Run(name, func(t *testing.T) {
			if verifyResult(pixels, sampleUUID, []byte(bad)) == nil {
				t.Fatal("accepted invalid output")
			}
		})
	}
}

func TestVerifyResultRejectsInvalidAssignment(t *testing.T) {
	for _, uuid := range []string{
		"", "0", "all", "GPU-00000000-0000-0000-0000-000000000000",
		strings.ToUpper(sampleUUID), strings.ToLower(sampleUUID),
		sampleUUID[:39], sampleUUID + " ", strings.Replace(sampleUUID, "-", ":", 1),
	} {
		if verifyResult([]byte{0, 2, 2, 250, 253}, uuid, []byte(sampleResult(uuid))) == nil {
			t.Fatalf("accepted invalid matching assignment %q", uuid)
		}
	}
}
