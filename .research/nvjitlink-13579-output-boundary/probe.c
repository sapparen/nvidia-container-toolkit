#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "nvJitLink.h"

static const char kValidPtx[] =
    ".version 7.0\n"
    ".target sm_75\n"
    ".address_size 64\n"
    ".visible .entry kernel()\n"
    "{\n"
    "    ret;\n"
    "}\n";

static const char kInvalidPtx[] =
    ".version 7.0\n"
    ".target sm_75\n"
    ".address_size 64\n"
    ".visible .entry broken(\n"
    "{\n"
    "    definitely_not_valid_ptx;\n"
    "}\n";

enum output_kind { OUTPUT_CUBIN, OUTPUT_INFO, OUTPUT_ERROR };

struct guarded_result {
    int api_result;
    int prefix_ok;
    size_t size;
    uint64_t hash;
    unsigned int last_byte;
};

static uint64_t fnv1a64(const unsigned char *data, size_t size) {
    uint64_t hash = UINT64_C(1469598103934665603);
    for (size_t i = 0; i < size; ++i) {
        hash ^= data[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static const char *kind_name(enum output_kind kind) {
    switch (kind) {
        case OUTPUT_CUBIN: return "cubin";
        case OUTPUT_INFO: return "info";
        case OUTPUT_ERROR: return "error";
    }
    return "unknown";
}

static nvJitLinkResult query_size(nvJitLinkHandle handle,
                                  enum output_kind kind,
                                  size_t *size) {
    switch (kind) {
        case OUTPUT_CUBIN:
            return nvJitLinkGetLinkedCubinSize(handle, size);
        case OUTPUT_INFO:
            return nvJitLinkGetInfoLogSize(handle, size);
        case OUTPUT_ERROR:
            return nvJitLinkGetErrorLogSize(handle, size);
    }
    return NVJITLINK_ERROR_INVALID_INPUT;
}

static nvJitLinkResult get_output(nvJitLinkHandle handle,
                                  enum output_kind kind,
                                  void *buffer) {
    switch (kind) {
        case OUTPUT_CUBIN:
            return nvJitLinkGetLinkedCubin(handle, buffer);
        case OUTPUT_INFO:
            return nvJitLinkGetInfoLog(handle, (char *)buffer);
        case OUTPUT_ERROR:
            return nvJitLinkGetErrorLog(handle, (char *)buffer);
    }
    return NVJITLINK_ERROR_INVALID_INPUT;
}

static int guarded_get(nvJitLinkHandle handle,
                       enum output_kind kind,
                       size_t size,
                       struct guarded_result *out) {
    const long page_long = sysconf(_SC_PAGESIZE);
    if (page_long <= 0 || out == NULL || size == 0) return -1;
    const size_t page = (size_t)page_long;
    if (size > SIZE_MAX - (page - 1)) return -1;
    const size_t writable = ((size + page - 1) / page) * page;
    if (writable > SIZE_MAX - (2 * page)) return -1;
    const size_t total = writable + (2 * page);

    unsigned char *mapping = mmap(NULL, total, PROT_NONE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        fprintf(stderr, "mmap failed: %s\n", strerror(errno));
        return -1;
    }
    unsigned char *region = mapping + page;
    if (mprotect(region, writable, PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "mprotect failed: %s\n", strerror(errno));
        munmap(mapping, total);
        return -1;
    }

    memset(region, 0xA5, writable);
    unsigned char *buffer = region + writable - size;
    const size_t prefix_size = (size_t)(buffer - region);
    nvJitLinkResult result = get_output(handle, kind, buffer);

    int prefix_ok = 1;
    for (size_t i = 0; i < prefix_size; ++i) {
        if (region[i] != 0xA5) {
            prefix_ok = 0;
            break;
        }
    }

    out->api_result = (int)result;
    out->prefix_ok = prefix_ok;
    out->size = size;
    out->hash = fnv1a64(buffer, size);
    out->last_byte = buffer[size - 1];
    if (munmap(mapping, total) != 0) {
        fprintf(stderr, "munmap failed: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static int parse_kind(const char *value, enum output_kind *kind) {
    if (strcmp(value, "cubin") == 0) { *kind = OUTPUT_CUBIN; return 0; }
    if (strcmp(value, "info") == 0) { *kind = OUTPUT_INFO; return 0; }
    if (strcmp(value, "error") == 0) { *kind = OUTPUT_ERROR; return 0; }
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s cubin|info|error [baseline|nocache|time]\n", argv[0]);
        return 64;
    }

    enum output_kind kind;
    if (parse_kind(argv[1], &kind) != 0) {
        fprintf(stderr, "unknown output kind: %s\n", argv[1]);
        return 64;
    }
    const char *profile = argc == 3 ? argv[2] : "baseline";

    const char *options[6];
    uint32_t option_count = 0;
    options[option_count++] = "-arch=sm_75";
    options[option_count++] = "-verbose";
    if (strcmp(profile, "nocache") == 0) {
        options[option_count++] = "-no-cache";
    } else if (strcmp(profile, "time") == 0) {
        options[option_count++] = "-time";
    } else if (strcmp(profile, "baseline") != 0) {
        fprintf(stderr, "unknown profile: %s\n", profile);
        return 64;
    }

    nvJitLinkHandle handle = NULL;
    nvJitLinkResult create_result = nvJitLinkCreate(&handle, option_count, options);
    printf("kind=%s profile=%s create=%d\n",
           kind_name(kind), profile, (int)create_result);
    if (create_result != NVJITLINK_SUCCESS || handle == NULL) return 1;

    const char *ptx = kind == OUTPUT_ERROR ? kInvalidPtx : kValidPtx;
    const size_t ptx_size = kind == OUTPUT_ERROR
                                ? sizeof(kInvalidPtx) - 1
                                : sizeof(kValidPtx) - 1;
    nvJitLinkResult add_result = nvJitLinkAddData(
        handle, NVJITLINK_INPUT_PTX, (void *)ptx, ptx_size,
        kind == OUTPUT_ERROR ? "invalid.ptx" : "valid.ptx");
    printf("add=%d\n", (int)add_result);

    nvJitLinkResult complete_result = add_result;
    if (add_result == NVJITLINK_SUCCESS) complete_result = nvJitLinkComplete(handle);
    printf("complete=%d\n", (int)complete_result);

    if (kind != OUTPUT_ERROR && complete_result != NVJITLINK_SUCCESS) {
        nvJitLinkDestroy(&handle);
        return 1;
    }
    if (kind == OUTPUT_ERROR && add_result == NVJITLINK_SUCCESS &&
        complete_result == NVJITLINK_SUCCESS) {
        fprintf(stderr, "invalid PTX unexpectedly linked successfully\n");
        nvJitLinkDestroy(&handle);
        return 1;
    }

    size_t size1 = SIZE_MAX;
    size_t size2 = SIZE_MAX;
    nvJitLinkResult size_result1 = query_size(handle, kind, &size1);
    nvJitLinkResult size_result2 = query_size(handle, kind, &size2);
    printf("size_result1=%d size1=%zu size_result2=%d size2=%zu stable=%d\n",
           (int)size_result1, size1, (int)size_result2, size2,
           size_result1 == size_result2 && size1 == size2);

    if (size_result1 != NVJITLINK_SUCCESS ||
        size_result2 != NVJITLINK_SUCCESS || size1 != size2) {
        nvJitLinkDestroy(&handle);
        return 2;
    }
    if (size1 == 0) {
        printf("empty_output=1\n");
        nvJitLinkDestroy(&handle);
        return 0;
    }

    struct guarded_result first = {0};
    struct guarded_result second = {0};
    if (guarded_get(handle, kind, size1, &first) != 0 ||
        guarded_get(handle, kind, size1, &second) != 0) {
        nvJitLinkDestroy(&handle);
        return 3;
    }

    size_t size3 = SIZE_MAX;
    nvJitLinkResult size_result3 = query_size(handle, kind, &size3);
    printf("first_api=%d first_prefix_ok=%d first_hash=%016" PRIx64
           " first_last=%u\n",
           first.api_result, first.prefix_ok, first.hash, first.last_byte);
    printf("second_api=%d second_prefix_ok=%d second_hash=%016" PRIx64
           " second_last=%u\n",
           second.api_result, second.prefix_ok, second.hash, second.last_byte);
    printf("size_result3=%d size3=%zu repeat_stable=%d\n",
           (int)size_result3, size3,
           size_result3 == NVJITLINK_SUCCESS && size3 == size1 &&
               first.hash == second.hash);

    int ok = first.api_result == NVJITLINK_SUCCESS &&
             second.api_result == NVJITLINK_SUCCESS &&
             first.prefix_ok && second.prefix_ok &&
             size_result3 == NVJITLINK_SUCCESS && size3 == size1 &&
             first.hash == second.hash;

    nvJitLinkResult destroy_result = nvJitLinkDestroy(&handle);
    printf("destroy=%d handle_null=%d verdict=%s\n",
           (int)destroy_result, handle == NULL, ok ? "PASS" : "FAIL");
    return ok && destroy_result == NVJITLINK_SUCCESS && handle == NULL ? 0 : 4;
}
