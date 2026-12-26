// vram-wipe: overwrite all free GPU memory with zeros.
//
// The guest agent runs this (as root, before the workload starts when the
// host says the card may hold an earlier VM's data, and always after the
// workload has exited) so nothing one VM left in VRAM reaches the next owner
// of the card, however that owner reads it.
//
// It claims every byte the driver will give it, zeroes it, and reads samples
// back. Exit status 0 means the free memory was covered; 2 means a large part
// of the memory could not be claimed (something still holds it), so the
// caller may retry; 1 is any other failure.
//
//   vram-wipe
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK (256ull << 20)
#define MINCHUNK (1ull << 20)
#define SAMPLE (64ull << 10)

typedef unsigned long long CUdeviceptr;
static int (*cuInit)(unsigned);
static int (*cuDeviceGetCount)(int *);
static int (*cuDeviceGet)(int *, int);
static int (*cuDeviceTotalMem_v2)(size_t *, int);
static int (*cuCtxCreate_v2)(void **, unsigned, int);
static int (*cuMemGetInfo_v2)(size_t *, size_t *);
static int (*cuMemAlloc_v2)(CUdeviceptr *, size_t);
static int (*cuMemsetD8_v2)(CUdeviceptr, unsigned char, size_t);
static int (*cuMemcpyDtoH_v2)(void *, CUdeviceptr, size_t);
static int (*cuCtxSynchronize)(void);
static int (*cuCtxDestroy_v2)(void *);

static int fail(const char *what, int rc) {
	printf("vram-wipe: FAIL: %s: error %d\n", what, rc);
	return 1;
}

#define LOAD(lib, name)                                                    \
	do {                                                               \
		void *sym = dlsym(lib, #name);                             \
		memcpy(&name, &sym, sizeof(name));                         \
		if (!name) {                                               \
			printf("vram-wipe: FAIL: no symbol " #name "\n");  \
			return 1;                                          \
		}                                                          \
	} while (0)

// zero_ok reports whether [p+off, p+off+n) reads back as zeros.
static int zero_ok(CUdeviceptr p, size_t off, size_t n, unsigned char *buf) {
	if (cuMemcpyDtoH_v2(buf, p + off, n) != 0)
		return 0;
	for (size_t i = 0; i < n; i++)
		if (buf[i])
			return 0;
	return 1;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	void *lib = dlopen("libcuda.so.1", RTLD_NOW);
	if (!lib) {
		printf("vram-wipe: FAIL: %s\n", dlerror());
		return 1;
	}
	LOAD(lib, cuInit);
	LOAD(lib, cuDeviceGetCount);
	LOAD(lib, cuDeviceGet);
	LOAD(lib, cuDeviceTotalMem_v2);
	LOAD(lib, cuCtxCreate_v2);
	LOAD(lib, cuMemGetInfo_v2);
	LOAD(lib, cuMemAlloc_v2);
	LOAD(lib, cuMemsetD8_v2);
	LOAD(lib, cuMemcpyDtoH_v2);
	LOAD(lib, cuCtxSynchronize);
	LOAD(lib, cuCtxDestroy_v2);

	int rc, dev, count = 0;
	void *ctx;
	size_t total = 0, freemem = 0, unused = 0;
	if ((rc = cuInit(0))) return fail("cuInit", rc);
	if ((rc = cuDeviceGetCount(&count))) return fail("cuDeviceGetCount", rc);
	// Only device 0 is wiped, so a second card would keep its data.
	if (count != 1) {
		printf("vram-wipe: FAIL: found %d cards, not 1\n", count);
		return 1;
	}
	if ((rc = cuDeviceGet(&dev, 0))) return fail("cuDeviceGet", rc);
	if ((rc = cuDeviceTotalMem_v2(&total, dev))) return fail("cuDeviceTotalMem", rc);
	if ((rc = cuCtxCreate_v2(&ctx, 0, dev))) return fail("cuCtxCreate", rc);
	if ((rc = cuMemGetInfo_v2(&freemem, &unused))) return fail("cuMemGetInfo", rc);

	if (total == 0 || freemem > total) {
		printf("vram-wipe: FAIL: the driver reports %zu MiB free of %zu MiB\n", freemem >> 20, total >> 20);
		return 1;
	}

	unsigned char *buf = malloc(SAMPLE);
	if (!buf) {
		printf("vram-wipe: FAIL: out of host memory\n");
		return 1;
	}

	// Keep every chunk allocated until the end, so each one is different memory.
	unsigned long long covered = 0;
	size_t size = CHUNK;
	while (size >= MINCHUNK) {
		CUdeviceptr p;
		if (cuMemAlloc_v2(&p, size) != 0) {
			size /= 2;
			continue;
		}
		if ((rc = cuMemsetD8_v2(p, 0, size))) return fail("cuMemsetD8", rc);
		if ((rc = cuCtxSynchronize())) return fail("cuCtxSynchronize", rc);
		// Start, middle and end of the chunk must read back as zero.
		if (!zero_ok(p, 0, SAMPLE, buf) || !zero_ok(p, size / 2, SAMPLE, buf) ||
		    !zero_ok(p, size - SAMPLE, SAMPLE, buf)) {
			printf("vram-wipe: FAIL: memory did not read back as zero\n");
			return 1;
		}
		covered += size;
		if (covered > total) {
			printf("vram-wipe: FAIL: the driver gave more memory than the card has\n");
			return 1;
		}
	}
	printf("vram-wipe: zeroed %llu of %zu MiB (%zu MiB were free at the start)\n", covered >> 20, total >> 20,
	       freemem >> 20);
	// The driver keeps a little for itself, and a context that is still being
	// torn down may hold memory for a moment. Anything well short of what
	// was free means the wipe is incomplete.
	if (covered < freemem - freemem / 50) {
		printf("vram-wipe: INCOMPLETE: part of the free memory could not be claimed\n");
		return 2;
	}
	if (freemem < total - total / 10) {
		printf("vram-wipe: INCOMPLETE: only %zu of %zu MiB were free; something else holds the rest\n",
		       freemem >> 20, total >> 20);
		return 2;
	}
	if ((rc = cuCtxDestroy_v2(ctx))) return fail("cuCtxDestroy", rc);
	printf("vram-wipe: ok\n");
	return 0;
}
