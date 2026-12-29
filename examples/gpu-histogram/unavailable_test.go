//go:build !cuda || !linux || !amd64 || !cgo

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNoCPUFallback(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"run", sampleUUID}, strings.NewReader("image"), &out, nil, cudaHistogram); err == nil || out.Len() != 0 {
		t.Fatal("non-CUDA build returned a GPU result")
	}
}
