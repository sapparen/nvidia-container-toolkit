#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NVVM_SUCCESS 0
#define MAX_WORKERS 64

typedef int nvvmResult;
typedef struct _nvvmProgram *nvvmProgram;

typedef nvvmResult (*fn_create_program)(nvvmProgram *);
typedef nvvmResult (*fn_destroy_program)(nvvmProgram *);
typedef nvvmResult (*fn_add_module)(nvvmProgram, const char *, size_t, const char *);
typedef nvvmResult (*fn_compile_program)(nvvmProgram, int, const char **);
typedef nvvmResult (*fn_verify_program)(nvvmProgram, int, const char **);
typedef nvvmResult (*fn_get_result_size)(nvvmProgram, size_t *);
typedef nvvmResult (*fn_get_result)(nvvmProgram, char *);

struct api {
    void *handle;
    fn_create_program create_program;
    fn_destroy_program destroy_program;
    fn_add_module add_module;
    fn_compile_program compile_program;
    fn_verify_program verify_program;
    fn_get_result_size get_result_size;
    fn_get_result get_result;
};

static const char k_ir[] =
    "target datalayout = \"e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-"
    "i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-v32:32:32-"
    "v64:64:64-v128:128:128-n16:32:64\"\n"
    "target triple = \"nvptx64-nvidia-cuda\"\n"
    "define void @kernel_C_CAUSAL_KM1() {\n"
    "entry:\n"
    "  ret void\n"
    "}\n"
    "!nvvm.annotations = !{!0}\n"
    "!nvvmir.version = !{!1}\n"
    "!0 = !{void ()* @kernel_C_CAUSAL_KM1, !\"kernel\", i32 1}\n"
    "!1 = !{i32 2, i32 0, i32 3, i32 2}\n";

static const char *k_options[] = {"-arch=compute_75", "-opt=0"};

static void fatal(const char *what) {
    fprintf(stderr, "fatal: %s: %s\n", what, strerror(errno));
    exit(90);
}

static void *must_symbol(void *handle, const char *name) {
    dlerror();
    void *symbol = dlsym(handle, name);
    const char *error = dlerror();
    if (error != NULL || symbol == NULL) {
        fprintf(stderr, "fatal: dlsym(%s): %s\n", name, error ? error : "null symbol");
        exit(91);
    }
    return symbol;
}

static void load_api(struct api *api, const char *library) {
    memset(api, 0, sizeof(*api));
    api->handle = dlopen(library, RTLD_NOW | RTLD_LOCAL);
    if (api->handle == NULL) {
        fprintf(stderr, "fatal: dlopen(%s): %s\n", library, dlerror());
        exit(92);
    }
#define LOAD(field, type, symbol_name) do { \
    void *raw = must_symbol(api->handle, symbol_name); \
    memcpy(&api->field, &raw, sizeof(type)); \
} while (0)
    LOAD(create_program, fn_create_program, "nvvmCreateProgram");
    LOAD(destroy_program, fn_destroy_program, "nvvmDestroyProgram");
    LOAD(add_module, fn_add_module, "nvvmAddModuleToProgram");
    LOAD(compile_program, fn_compile_program, "nvvmCompileProgram");
    LOAD(verify_program, fn_verify_program, "nvvmVerifyProgram");
    LOAD(get_result_size, fn_get_result_size, "nvvmGetCompiledResultSize");
    LOAD(get_result, fn_get_result, "nvvmGetCompiledResult");
#undef LOAD
}

static nvvmProgram make_program(struct api *api) {
    nvvmProgram program = NULL;
    nvvmResult rc = api->create_program(&program);
    if (rc != NVVM_SUCCESS || program == NULL) {
        fprintf(stderr, "nvvmCreateProgram failed rc=%d program=%p\n", rc, (void *)program);
        exit(93);
    }
    rc = api->add_module(program, k_ir, strlen(k_ir), "c_causal_km1.ll");
    if (rc != NVVM_SUCCESS) {
        fprintf(stderr, "nvvmAddModuleToProgram failed rc=%d\n", rc);
        (void)api->destroy_program(&program);
        exit(94);
    }
    return program;
}

static void destroy_program(struct api *api, nvvmProgram *program) {
    nvvmResult rc = api->destroy_program(program);
    if (rc != NVVM_SUCCESS) {
        fprintf(stderr, "nvvmDestroyProgram failed rc=%d\n", rc);
        exit(95);
    }
}

enum operation {
    OP_COMPILE,
    OP_VERIFY,
};

struct worker {
    struct api *api;
    nvvmProgram program;
    pthread_barrier_t *barrier;
    pthread_mutex_t *mutex;
    enum operation operation;
    nvvmResult rc;
};

static void *worker_main(void *opaque) {
    struct worker *worker = opaque;
    int barrier_rc = pthread_barrier_wait(worker->barrier);
    if (barrier_rc != 0 && barrier_rc != PTHREAD_BARRIER_SERIAL_THREAD) {
        errno = barrier_rc;
        fatal("pthread_barrier_wait");
    }
    if (worker->mutex != NULL) {
        int lock_rc = pthread_mutex_lock(worker->mutex);
        if (lock_rc != 0) {
            errno = lock_rc;
            fatal("pthread_mutex_lock");
        }
    }
    if (worker->operation == OP_COMPILE) {
        worker->rc = worker->api->compile_program(worker->program, 2, k_options);
    } else {
        worker->rc = worker->api->verify_program(worker->program, 0, NULL);
    }
    if (worker->mutex != NULL) {
        int unlock_rc = pthread_mutex_unlock(worker->mutex);
        if (unlock_rc != 0) {
            errno = unlock_rc;
            fatal("pthread_mutex_unlock");
        }
    }
    return NULL;
}

static void allocator_probe(void) {
    size_t sizes[] = {31, 127, 1024, 65536, 1048576};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        unsigned char *buffer = malloc(sizes[i]);
        if (buffer == NULL) {
            fatal("malloc");
        }
        memset(buffer, (int)(0x41 + i), sizes[i]);
        free(buffer);
    }
}

static void validate_result(struct api *api, nvvmProgram program) {
    size_t size = 0;
    nvvmResult rc = api->get_result_size(program, &size);
    if (rc != NVVM_SUCCESS || size == 0 || size > (128U * 1024U * 1024U)) {
        fprintf(stderr, "nvvmGetCompiledResultSize failed rc=%d size=%zu\n", rc, size);
        exit(96);
    }
    char *buffer = malloc(size);
    if (buffer == NULL) {
        fatal("malloc result");
    }
    rc = api->get_result(program, buffer);
    if (rc != NVVM_SUCCESS || strstr(buffer, "kernel_C_CAUSAL_KM1") == NULL) {
        fprintf(stderr, "nvvmGetCompiledResult failed rc=%d kernel_present=%d\n",
                rc, strstr(buffer, "kernel_C_CAUSAL_KM1") != NULL);
        free(buffer);
        exit(97);
    }
    free(buffer);
}

static void launch_workers(
    struct api *api,
    nvvmProgram *programs,
    int workers,
    enum operation operation,
    bool mutex_enabled
) {
    pthread_t threads[MAX_WORKERS];
    struct worker contexts[MAX_WORKERS];
    pthread_barrier_t barrier;
    pthread_mutex_t mutex;

    int rc = pthread_barrier_init(&barrier, NULL, (unsigned)workers + 1U);
    if (rc != 0) {
        errno = rc;
        fatal("pthread_barrier_init");
    }
    if (mutex_enabled) {
        rc = pthread_mutex_init(&mutex, NULL);
        if (rc != 0) {
            errno = rc;
            fatal("pthread_mutex_init");
        }
    }

    for (int i = 0; i < workers; i++) {
        contexts[i] = (struct worker){
            .api = api,
            .program = programs[i],
            .barrier = &barrier,
            .mutex = mutex_enabled ? &mutex : NULL,
            .operation = operation,
            .rc = -999,
        };
        rc = pthread_create(&threads[i], NULL, worker_main, &contexts[i]);
        if (rc != 0) {
            errno = rc;
            fatal("pthread_create");
        }
    }

    rc = pthread_barrier_wait(&barrier);
    if (rc != 0 && rc != PTHREAD_BARRIER_SERIAL_THREAD) {
        errno = rc;
        fatal("pthread_barrier_wait main");
    }
    for (int i = 0; i < workers; i++) {
        rc = pthread_join(threads[i], NULL);
        if (rc != 0) {
            errno = rc;
            fatal("pthread_join");
        }
        if (contexts[i].rc != NVVM_SUCCESS) {
            fprintf(stderr, "worker %d operation rc=%d\n", i, contexts[i].rc);
            exit(98);
        }
    }

    (void)pthread_barrier_destroy(&barrier);
    if (mutex_enabled) {
        (void)pthread_mutex_destroy(&mutex);
    }
}

static int run_single_or_serial(struct api *api, int workers, int iterations) {
    for (int iteration = 0; iteration < iterations; iteration++) {
        nvvmProgram program = make_program(api);
        for (int i = 0; i < workers; i++) {
            nvvmResult rc = api->compile_program(program, 2, k_options);
            if (rc != NVVM_SUCCESS) {
                fprintf(stderr, "serial compile rc=%d iteration=%d call=%d\n", rc, iteration, i);
                return 20;
            }
        }
        validate_result(api, program);
        destroy_program(api, &program);
        allocator_probe();
    }
    return 0;
}

static int run_same(struct api *api, int workers, int iterations, enum operation operation, bool mutex_enabled) {
    for (int iteration = 0; iteration < iterations; iteration++) {
        nvvmProgram program = make_program(api);
        nvvmProgram programs[MAX_WORKERS];
        for (int i = 0; i < workers; i++) {
            programs[i] = program;
        }
        launch_workers(api, programs, workers, operation, mutex_enabled);
        if (operation == OP_COMPILE) {
            validate_result(api, program);
        }
        destroy_program(api, &program);
        allocator_probe();
    }
    return 0;
}

static int run_separate(struct api *api, int workers, int iterations) {
    for (int iteration = 0; iteration < iterations; iteration++) {
        nvvmProgram programs[MAX_WORKERS];
        for (int i = 0; i < workers; i++) {
            programs[i] = make_program(api);
        }
        launch_workers(api, programs, workers, OP_COMPILE, false);
        for (int i = 0; i < workers; i++) {
            validate_result(api, programs[i]);
            destroy_program(api, &programs[i]);
        }
        allocator_probe();
    }
    return 0;
}

static int parse_positive(const char *text, const char *name) {
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value <= 0 || value > 1000000) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(99);
    }
    return (int)value;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s LIB MODE WORKERS ITERATIONS\n", argv[0]);
        return 2;
    }
    const char *library = argv[1];
    const char *mode = argv[2];
    int workers = parse_positive(argv[3], "workers");
    int iterations = parse_positive(argv[4], "iterations");
    if (workers > MAX_WORKERS) {
        fprintf(stderr, "workers exceeds MAX_WORKERS=%d\n", MAX_WORKERS);
        return 3;
    }

    struct api api;
    load_api(&api, library);
    int rc;
    if (strcmp(mode, "single") == 0 || strcmp(mode, "serial") == 0) {
        rc = run_single_or_serial(&api, workers, iterations);
    } else if (strcmp(mode, "same-compile") == 0) {
        rc = run_same(&api, workers, iterations, OP_COMPILE, false);
    } else if (strcmp(mode, "same-verify") == 0) {
        rc = run_same(&api, workers, iterations, OP_VERIFY, false);
    } else if (strcmp(mode, "mutex-compile") == 0) {
        rc = run_same(&api, workers, iterations, OP_COMPILE, true);
    } else if (strcmp(mode, "separate-compile") == 0) {
        rc = run_separate(&api, workers, iterations);
    } else {
        fprintf(stderr, "unsupported mode: %s\n", mode);
        return 4;
    }
    printf("{\"mode\":\"%s\",\"workers\":%d,\"iterations\":%d,\"rc\":%d}\n",
           mode, workers, iterations, rc);
    if (api.handle != NULL) {
        (void)dlclose(api.handle);
    }
    return rc;
}
