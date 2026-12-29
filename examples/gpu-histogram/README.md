# GPU exposure histogram

Each byte of the input is one grayscale pixel. The CUDA worker counts the
pixels at each intensity from 0 through 255. The first and last bins show how
many pixels are clipped to black or white. Inputs must contain 1 to 16,777,216
pixels with no header or padding.

## Build

The ordinary Go build supports verification. It refuses GPU work.

```sh
GOWORK=off go build -o ./histogram-verify .
```

Build the worker from this directory in a Linux amd64 CUDA toolkit builder.
Set `CUDA_HOME` to the toolkit root and `GPU_ARCH` to the target architecture
accepted by that toolkit. Use a fresh private output directory so a cached
link cannot reuse an older CUDA archive.

```sh
work=$(mktemp -d)
"$CUDA_HOME/bin/nvcc" --lib -Xcompiler=-fPIC -arch="${GPU_ARCH:?}" \
  cuda/histogram.cu -o "$work/libhistogram.a"
GOWORK=off CGO_ENABLED=1 GOCACHE="$work/cache" \
  CGO_LDFLAGS="-L$work -L$CUDA_HOME/lib64" \
  go build -tags cuda -trimpath -o "$work/gpu-histogram" .
```

## Run and verify

Use one process per attempt. The host must supply a previously admitted,
exclusively reserved physical device UUID. The worker requires exactly one
visible device matching it and emits one JSON line only after successful
synchronization, transfer and cleanup.

- With trusted stdin, use `gpu-histogram run "$GPU_UUID" < pixels.raw`.
- For command adapters without stdin, package a **public fixture** at
  `/opt/gpu-histogram/pixels.raw` in the approved immutable workload image.
  Use the command arguments `gpu-histogram run "$GPU_UUID" --image`. The file
  must be regular, read-only and covered by the image digest. No extra mount
  or fallback to stdin is needed.

Require successful exit and complete stdout capture. On the verifier host,
use the original pixels and the device UUID from the trusted assignment.
Save the captured bytes in a private regular file named `result.json`.

```sh
./histogram-verify verify "$GPU_UUID" result.json < pixels.raw
```

Exit zero means the input digest, assigned UUID, CUDA label and all 256 bins
match the CPU reference. The result cannot attest to device use. The host
must independently bind the workload and image digest to the attempt, observe
GPU execution and isolation, and verify quiescence before releasing the
reservation, including on cancellation. This example does not grant access,
measure GPU time or establish hardware qualification.
