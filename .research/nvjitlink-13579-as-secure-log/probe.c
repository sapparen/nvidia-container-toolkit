#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "nvJitLink.h"

static unsigned char *read_file(const char *path, size_t *size_out) {
    FILE *stream = fopen(path, "rb");
    if (stream == NULL) {
        fprintf(stderr, "read_open_error=%s errno=%d (%s)\n", path, errno, strerror(errno));
        return NULL;
    }
    if (fseek(stream, 0, SEEK_END) != 0) {
        fprintf(stderr, "read_seek_error=%s errno=%d (%s)\n", path, errno, strerror(errno));
        fclose(stream);
        return NULL;
    }
    long length = ftell(stream);
    if (length < 0 || fseek(stream, 0, SEEK_SET) != 0) {
        fprintf(stderr, "read_size_error=%s errno=%d (%s)\n", path, errno, strerror(errno));
        fclose(stream);
        return NULL;
    }
    unsigned char *buffer = malloc((size_t)length == 0 ? 1 : (size_t)length);
    if (buffer == NULL) {
        fprintf(stderr, "read_alloc_error=%s size=%ld\n", path, length);
        fclose(stream);
        return NULL;
    }
    if ((size_t)length != 0 && fread(buffer, 1, (size_t)length, stream) != (size_t)length) {
        fprintf(stderr, "read_data_error=%s errno=%d (%s)\n", path, errno, strerror(errno));
        free(buffer);
        fclose(stream);
        return NULL;
    }
    fclose(stream);
    *size_out = (size_t)length;
    return buffer;
}

static void print_logs(nvJitLinkHandle handle) {
    size_t size = 0;
    if (handle == NULL) {
        return;
    }
    if (nvJitLinkGetErrorLogSize(handle, &size) == NVJITLINK_SUCCESS && size > 1) {
        char *log = calloc(size + 1, 1);
        if (log != NULL && nvJitLinkGetErrorLog(handle, log) == NVJITLINK_SUCCESS) {
            fprintf(stderr, "error_log_begin\n%s\nerror_log_end\n", log);
        }
        free(log);
    }
    size = 0;
    if (nvJitLinkGetInfoLogSize(handle, &size) == NVJITLINK_SUCCESS && size > 1) {
        char *log = calloc(size + 1, 1);
        if (log != NULL && nvJitLinkGetInfoLog(handle, log) == NVJITLINK_SUCCESS) {
            fprintf(stderr, "info_log_begin\n%s\ninfo_log_end\n", log);
        }
        free(log);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s MODE INPUT_LTOIR\n", argv[0]);
        return 64;
    }

    const char *mode = argv[1];
    const char *input_path = argv[2];
    const char *options[8];
    uint32_t option_count = 0;
    options[option_count++] = "-arch=sm_75";
    options[option_count++] = "-verbose";
    if (strcmp(mode, "plain") == 0) {
        /* no additional options */
    } else if (strcmp(mode, "lto") == 0) {
        options[option_count++] = "-lto";
    } else if (strcmp(mode, "lto-ptx") == 0) {
        options[option_count++] = "-lto";
        options[option_count++] = "-ptx";
    } else {
        fprintf(stderr, "unknown_mode=%s\n", mode);
        return 64;
    }

    const char *as_log = getenv("AS_SECURE_LOG_FILE");
    const char *secure_as_log = secure_getenv("AS_SECURE_LOG_FILE");
    printf("uid=%ld euid=%ld gid=%ld egid=%ld at_secure=%lu\n",
           (long)getuid(), (long)geteuid(), (long)getgid(), (long)getegid(),
           getauxval(AT_SECURE));
    printf("AS_SECURE_LOG_FILE=%s\n", as_log == NULL ? "<NULL>" : as_log);
    printf("secure_AS_SECURE_LOG_FILE=%s\n",
           secure_as_log == NULL ? "<NULL>" : secure_as_log);
    printf("mode=%s input=%s option_count=%u\n", mode, input_path, option_count);
    for (uint32_t i = 0; i < option_count; ++i) {
        printf("option[%u]=%s\n", i, options[i]);
    }

    size_t input_size = 0;
    unsigned char *input = read_file(input_path, &input_size);
    if (input == NULL) {
        return 65;
    }
    printf("input_size=%zu\n", input_size);

    nvJitLinkHandle handle = NULL;
    nvJitLinkResult result = nvJitLinkCreate(&handle, option_count, options);
    printf("create=%d\n", (int)result);
    if (result == NVJITLINK_SUCCESS) {
        result = nvJitLinkAddData(handle,
                                  NVJITLINK_INPUT_LTOIR,
                                  input,
                                  input_size,
                                  input_path);
        printf("add=%d\n", (int)result);
    }
    if (result == NVJITLINK_SUCCESS) {
        result = nvJitLinkComplete(handle);
        printf("complete=%d\n", (int)result);
    }
    print_logs(handle);
    if (handle != NULL) {
        nvJitLinkResult destroy_result = nvJitLinkDestroy(&handle);
        printf("destroy=%d\n", (int)destroy_result);
    }
    free(input);

    /* Expected parser rejections are part of the matrix, not harness failures. */
    return 0;
}
