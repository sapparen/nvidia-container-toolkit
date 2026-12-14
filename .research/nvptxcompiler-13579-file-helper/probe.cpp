#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvPTXCompiler.h"

static const char kPtx[] =
    ".version 7.0\n"
    ".target sm_50\n"
    ".address_size 64\n"
    ".visible .entry kernel()\n"
    "{\n"
    "    ret;\n"
    "}\n";

static void print_logs(nvPTXCompilerHandle compiler) {
    size_t size = 0;
    if (nvPTXCompilerGetErrorLogSize(compiler, &size) == NVPTXCOMPILE_SUCCESS && size > 1) {
        char *log = static_cast<char *>(calloc(size + 1, 1));
        if (log != nullptr && nvPTXCompilerGetErrorLog(compiler, log) == NVPTXCOMPILE_SUCCESS) {
            fprintf(stderr, "error_log=%s\n", log);
        }
        free(log);
    }

    size = 0;
    if (nvPTXCompilerGetInfoLogSize(compiler, &size) == NVPTXCOMPILE_SUCCESS && size > 1) {
        char *log = static_cast<char *>(calloc(size + 1, 1));
        if (log != nullptr && nvPTXCompilerGetInfoLog(compiler, log) == NVPTXCOMPILE_SUCCESS) {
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
    int option_count = 0;
    options[option_count++] = "--gpu-name=sm_75";
    options[option_count++] = "--verbose";

    if (strcmp(mode, "debug") == 0) {
        options[option_count++] = "--device-debug";
    } else if (strcmp(mode, "noopt") == 0) {
        options[option_count++] = "--opt-level=0";
    } else if (strcmp(mode, "split") == 0) {
        options[option_count++] = "--split-compile=2";
    } else if (strcmp(mode, "baseline") != 0) {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 64;
    }

    printf("mode=%s option_count=%d\n", mode, option_count);
    for (int index = 0; index < option_count; ++index) {
        printf("option[%d]=%s\n", index, options[index]);
    }

    unsigned int api_major = 0;
    unsigned int api_minor = 0;
    nvPTXCompileResult result = nvPTXCompilerGetVersion(&api_major, &api_minor);
    printf("get_version=%d api_version=%u.%u\n", static_cast<int>(result), api_major, api_minor);

    nvPTXCompilerHandle compiler = nullptr;
    result = nvPTXCompilerCreate(&compiler, sizeof(kPtx) - 1, kPtx);
    printf("create=%d\n", static_cast<int>(result));
    if (result != NVPTXCOMPILE_SUCCESS) {
        return 1;
    }

    result = nvPTXCompilerCompile(compiler, option_count, options);
    printf("compile=%d\n", static_cast<int>(result));

    if (result == NVPTXCOMPILE_SUCCESS || result == NVPTXCOMPILE_PARSE_ONLY_SUCCESS) {
        size_t image_size = 0;
        nvPTXCompileResult size_result = nvPTXCompilerGetCompiledProgramSize(compiler, &image_size);
        printf("get_program_size=%d image_size=%zu\n", static_cast<int>(size_result), image_size);
        if (size_result == NVPTXCOMPILE_SUCCESS && image_size > 0) {
            unsigned char *image = static_cast<unsigned char *>(malloc(image_size));
            if (image == nullptr) {
                result = NVPTXCOMPILE_ERROR_OUT_OF_MEMORY;
            } else {
                nvPTXCompileResult get_result = nvPTXCompilerGetCompiledProgram(compiler, image);
                printf("get_program=%d fnv1a64=%016" PRIx64 "\n",
                       static_cast<int>(get_result),
                       get_result == NVPTXCOMPILE_SUCCESS ? fnv1a64(image, image_size) : UINT64_C(0));
                if (get_result != NVPTXCOMPILE_SUCCESS) {
                    result = get_result;
                }
                free(image);
            }
        } else if (size_result != NVPTXCOMPILE_SUCCESS) {
            result = size_result;
        }
    }

    print_logs(compiler);
    nvPTXCompileResult destroy_result = nvPTXCompilerDestroy(&compiler);
    printf("destroy=%d\n", static_cast<int>(destroy_result));
    return result == NVPTXCOMPILE_SUCCESS ? 0 : 1;
}
