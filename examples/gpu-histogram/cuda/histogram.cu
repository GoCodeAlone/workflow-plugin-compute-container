#include <cuda_runtime.h>
#include <stdint.h>
#include <string.h>

__global__ void histogramKernel(const uint8_t *pixels, uint32_t count, uint32_t *bins) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        atomicAdd(&bins[pixels[i]], 1u);
    }
}

// One process per attempt. The host must establish exclusive admission and
// device isolation independently. Visibility here is only a consistency check.
extern "C" int histogram(const uint8_t *uuid, const uint8_t *pixels, uint32_t count, uint32_t *bins) {
    int visible = 0;
    cudaError_t status = cudaGetDeviceCount(&visible);
    if (status != cudaSuccess) return status;
    if (visible != 1) return -1;

    cudaDeviceProp props{};
    status = cudaGetDeviceProperties(&props, 0);
    if (status != cudaSuccess) return status;
    if (memcmp(props.uuid.bytes, uuid, 16) != 0) return -2;

    status = cudaSetDevice(0);
    if (status != cudaSuccess) return status;
    uint8_t *input = nullptr;
    uint32_t *output = nullptr;
    constexpr size_t size = 256 * sizeof(uint32_t);
    status = cudaMalloc(&input, count);
    if (status == cudaSuccess) status = cudaMalloc(&output, size);
    if (status == cudaSuccess) status = cudaMemset(output, 0, size);
    if (status == cudaSuccess) status = cudaMemcpy(input, pixels, count, cudaMemcpyHostToDevice);
    if (status == cudaSuccess) {
        histogramKernel<<<(count + 255) / 256, 256>>>(input, count, output);
        status = cudaGetLastError();
    }
    if (status == cudaSuccess) status = cudaDeviceSynchronize();
    if (status == cudaSuccess) status = cudaMemcpy(bins, output, size, cudaMemcpyDeviceToHost);

    // Attempt all cleanup even after a failed launch or copy. Never publish
    // the result if either free or final context teardown failed.
    auto record = [&](cudaError_t result) {
        if (status == cudaSuccess) status = result;
    };
    if (output) record(cudaFree(output));
    if (input) record(cudaFree(input));
    record(cudaDeviceReset());
    return status;
}
