//go:build cuda && linux && amd64 && cgo

package main

/*
#cgo LDFLAGS: -lhistogram -lcudart_static -lstdc++ -ldl -lpthread -lrt
#include <stdint.h>
int histogram(const uint8_t *uuid, const uint8_t *pixels, uint32_t count, uint32_t *bins);
*/
import "C"

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

func cudaHistogram(uuid string, pixels []byte) ([256]uint32, error) {
	var bins [256]uint32
	if !validDeviceUUID(uuid) || len(pixels) == 0 || len(pixels) > maxInputBytes {
		return bins, errors.New("invalid CUDA histogram request")
	}
	id, err := hex.DecodeString(strings.ReplaceAll(uuid[4:], "-", ""))
	if err != nil {
		return bins, err
	}
	// A single synchronous call owns the CUDA context on its current thread.
	code := C.histogram((*C.uint8_t)(&id[0]), (*C.uint8_t)(&pixels[0]), C.uint32_t(len(pixels)), (*C.uint32_t)(&bins[0]))
	if code != 0 {
		return [256]uint32{}, fmt.Errorf("CUDA histogram failed (status %d)", code)
	}
	return bins, nil
}
