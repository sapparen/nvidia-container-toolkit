#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvJitLink.h"

static const char kPtx[] =
    ".version 7.0\n"
    ".target sm_75\n"
    ".address_size 64\n"
    ".visible .entry kernel()\n"
    "{\n"
    "    ret;\n"
    "}\n";

static void print_logs(nvJitLinkHandle handle) {
    size_t size = 0;
    if (nvJitLinkGetErrorLogSize(handle, &size) == NVJITLINK_SUCCESS && size > 1) {
        char *log = calloc(size + 1, 1);
        if (log != NULL && nvJitLinkGetErrorLog(handle, log) == NVJITLINK_SUCCESS) {
            fprintf(stderr, "error_log=%s\n", log);
        }
        free(log);
    }

    size = 0;
    if (nvJitLinkGetInfoLogSize(handle, &size) == NVJITLINK_SUCCESS && size > 1) {
        char *log = calloc(size + 1, 1);
        if (log != NULL && nvJitLinkGetInfoLog(handle, log) == NVJITLINK_SUCCESS) {
            fprintf(stderr, "info_log=%s\n", log);
        }
        free(log);
    }
}

static uint64_t fnv1a64(const unsigned char *data, size_t size) {
    uint64_t hash = UINT64_C(1469598103934665603);
    for (size_t index = 0; index < size; ++index) {
        hash ^= data[index];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "baseline";
    const char *options[8];
    uint32_t option_count = 0;
    options[option_count++] = "-arch=sm_75";
    options[option_count++] = "-verbose";

    if (strcmp(mode, "xptxas") == 0) {
        options[option_count++] = "-Xptxas=-v";
    } else if (strcmp(mode, "nocache") == 0) {
        options[option_count++] = "-no-cache";
    } else if (strcmp(mode, "time") == 0) {
        options[option_count++] = "-time";
    } else if (strcmp(mode, "baseline") != 0) {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 64;
    }

    printf("mode=%s option_count=%u\n", mode, option_count);
    for (uint32_t index = 0; index < option_count; ++index) {
        printf("option[%u]=%s\n", index, options[index]);
    }

    nvJitLinkHandle handle = NULL;
    nvJitLinkResult result = nvJitLinkCreate(&handle, option_count, options);
    printf("create=%d\n", (int)result);
    if (result != NVJITLINK_SUCCESS) {
        return 1;
    }

    result = nvJitLinkAddData(handle,
                              NVJITLINK_INPUT_PTX,
                              (void *)kPtx,
                              sizeof(kPtx) - 1,
                              "memory.ptx");
    printf("add=%d\n", (int)result);
    if (result == NVJITLINK_SUCCESS) {
        result = nvJitLinkComplete(handle);
        printf("complete=%d\n", (int)result);
    }

    if (result == NVJITLINK_SUCCESS) {
        size_t cubin_size = 0;
        result = nvJitLinkGetLinkedCubinSize(handle, &cubin_size);
        printf("get_cubin_size=%d cubin_size=%zu\n", (int)result, cubin_size);
        if (result == NVJITLINK_SUCCESS && cubin_size > 0) {
            unsigned char *cubin = malloc(cubin_size);
            if (cubin == NULL) {
                result = NVJITLINK_ERROR_INTERNAL;
            } else {
                result = nvJitLinkGetLinkedCubin(handle, cubin);
                printf("get_cubin=%d fnv1a64=%016" PRIx64 "\n",
                       (int)result,
                       result == NVJITLINK_SUCCESS ? fnv1a64(cubin, cubin_size) : UINT64_C(0));
                free(cubin);
            }
        }
    }

    print_logs(handle);
    nvJitLinkDestroy(&handle);
    return result == NVJITLINK_SUCCESS ? 0 : 1;
}
