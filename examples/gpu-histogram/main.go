// gpu-histogram computes a grayscale exposure histogram on an assigned CUDA
// device. Verification is a separate operation on the original input.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.DirFS("/opt/gpu-histogram"), cudaHistogram); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer, image fs.FS, execute func(string, []byte) ([256]uint32, error)) error {
	fromImage := len(args) == 3 && args[0] == "run" && args[2] == "--image"
	worker := fromImage || (len(args) == 2 && args[0] == "run")
	verify := len(args) == 3 && args[0] == "verify"
	if (!worker && !verify) || !validDeviceUUID(args[1]) {
		return errors.New("usage: gpu-histogram (run GPU-uuid [--image] | verify GPU-uuid result.json) < pixels.raw")
	}
	var source fs.File
	if fromImage {
		f, err := image.Open("pixels.raw")
		if err != nil {
			return err
		}
		source, in = f, f
	}
	pixels, err := readPixels(in)
	if source != nil {
		err = errors.Join(err, source.Close())
	}
	if err != nil {
		return err
	}
	if verify {
		f, err := os.Open(args[2])
		if err != nil {
			return err
		}
		// Even 256 ten-digit counts fit within 4 KiB. Never accept a prefix.
		raw, err := io.ReadAll(io.LimitReader(f, 4097))
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		return verifyResult(pixels, args[1], raw)
	}

	bins, err := execute(args[1], pixels)
	if err != nil {
		return err
	}
	var total uint64
	for _, count := range bins {
		total += uint64(count)
	}
	if total != uint64(len(pixels)) {
		return errors.New("GPU histogram has incorrect pixel count")
	}
	return json.NewEncoder(out).Encode(histogramResult{
		Backend: "cuda", DeviceUUID: args[1],
		InputSHA256: fmt.Sprintf("%x", sha256.Sum256(pixels)), Bins: bins,
	})
}
