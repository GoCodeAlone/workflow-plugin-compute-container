//go:build !cuda || !linux || !amd64 || !cgo

package main

import "errors"

func cudaHistogram(string, []byte) ([256]uint32, error) {
	return [256]uint32{}, errors.New("GPU execution requires the Linux amd64 CUDA build")
}
