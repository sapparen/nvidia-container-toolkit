#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

typedef int (*nvvm_llvm_version_fn)(const char *, int *);
typedef const char *(*nvvm_error_string_fn)(int);
typedef int (*nvvm_version_fn)(int *, int *);

static nvvm_llvm_version_fn g_llvm_version;
static nvvm_error_string_fn g_error_string;
static _Atomic unsigned long g_mismatches = 0;

static double monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static const char *err_name(int rc) {
    const char *s = g_error_string ? g_error_string(rc) : NULL;
    return s ? s : "<unavailable>";
}

static void emit_case(const char *name, const unsigned char *s, size_t len,
                      int expected_success, int *semantic_failures) {
    int major = 0x41414141;
    double start = monotonic_ms();
    int rc = g_llvm_version((const char *)s, &major);
    double elapsed = monotonic_ms() - start;
    int semantic_ok = expected_success < 0 || (!!(rc == 0) == !!expected_success);
    if (!semantic_ok) (*semantic_failures)++;
    printf("{\"case\":\"%s\",\"len\":%zu,\"rc\":%d,\"error\":\"%s\","
           "\"major\":%d,\"expected_success\":%d,\"semantic_ok\":%s,\"elapsed_ms\":%.3f}\n",
           name, len, rc, err_name(rc), major, expected_success,
           semantic_ok ? "true" : "false", elapsed);
    fflush(stdout);
}

struct guarded_string {
    unsigned char *mapping;
    size_t mapping_len;
    unsigned char *s;
    size_t len;
};

static struct guarded_string make_guarded(size_t len) {
    struct guarded_string out = {0};
    long p = sysconf(_SC_PAGESIZE);
    if (p <= 0) {
        fprintf(stderr, "sysconf(_SC_PAGESIZE) failed\n");
        exit(2);
    }
    size_t page = (size_t)p;
    if (len > SIZE_MAX - 1 - page) {
        fprintf(stderr, "length overflow\n");
        exit(2);
    }
    size_t data_pages = (len + 1 + page - 1) / page;
    if (data_pages == 0) data_pages = 1;
    size_t mapping_len = (data_pages + 1) * page;
    unsigned char *mapping = mmap(NULL, mapping_len, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        perror("mmap");
        exit(2);
    }
    if (mprotect(mapping + data_pages * page, page, PROT_NONE) != 0) {
        perror("mprotect");
        exit(2);
    }
    unsigned char *s = mapping + data_pages * page - (len + 1);
    memset(s, '9', len);
    if (len >= 8) memcpy(s, "compute_", 8);
    s[len] = '\0';
    out.mapping = mapping;
    out.mapping_len = mapping_len;
    out.s = s;
    out.len = len;
    return out;
}

static void free_guarded(struct guarded_string *g) {
    if (g->mapping && munmap(g->mapping, g->mapping_len) != 0) perror("munmap");
    memset(g, 0, sizeof(*g));
}

static void emit_guarded_output_case(const char *name, const char *arch,
                                     int expected_success, int *semantic_failures) {
    long p = sysconf(_SC_PAGESIZE);
    if (p <= 0) {
        fprintf(stderr, "sysconf(_SC_PAGESIZE) failed\n");
        exit(2);
    }
    size_t page = (size_t)p;
    unsigned char *mapping = mmap(NULL, page * 2, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        perror("mmap guarded output");
        exit(2);
    }
    if (mprotect(mapping + page, page, PROT_NONE) != 0) {
        perror("mprotect guarded output");
        exit(2);
    }
    int *out = (int *)(void *)(mapping + page - sizeof(int));
    *out = 0x42424242;
    double start = monotonic_ms();
    int rc = g_llvm_version(arch, out);
    double elapsed = monotonic_ms() - start;
    int semantic_ok = expected_success < 0 || (!!(rc == 0) == !!expected_success);
    if (!semantic_ok) (*semantic_failures)++;
    printf("{\"case\":\"%s\",\"arch\":\"%s\",\"rc\":%d,"
           "\"error\":\"%s\",\"major\":%d,\"expected_success\":%d,"
           "\"semantic_ok\":%s,\"elapsed_ms\":%.3f}\n",
           name, arch, rc, err_name(rc), *out, expected_success,
           semantic_ok ? "true" : "false", elapsed);
    fflush(stdout);
    if (munmap(mapping, page * 2) != 0) perror("munmap guarded output");
}

struct baseline {
    const char *s;
    int rc;
    int major;
};

struct thread_arg {
    const struct baseline *base;
    size_t count;
    unsigned iterations;
    unsigned id;
};

static void *thread_main(void *opaque) {
    struct thread_arg *arg = (struct thread_arg *)opaque;
    for (unsigned i = 0; i < arg->iterations; i++) {
        const struct baseline *b = &arg->base[(i + arg->id) % arg->count];
        int major = 0x51515151;
        int rc = g_llvm_version(b->s, &major);
        if (rc != b->rc || (rc == 0 && major != b->major)) {
            atomic_fetch_add_explicit(&g_mismatches, 1, memory_order_relaxed);
        }
    }
    return NULL;
}

static int run_suite(void) {
    int semantic_failures = 0;
    static const char *supported[] = {
        "compute_75", "compute_80", "compute_87", "compute_89", "compute_90",
        "compute_90a", "compute_100", "compute_100a", "compute_100f",
        "compute_103", "compute_103a", "compute_103f", "compute_110",
        "compute_110a", "compute_110f", "compute_120", "compute_120a",
        "compute_120f", "compute_121", "compute_121a", "compute_121f"
    };
    static const char *unsupported[] = {
        "", "compute_", "compute_0", "compute_1", "compute_74", "compute_075",
        " compute_75", "compute_75a", "compute_75f", "compute_90A",
        "compute_90aa", "compute_90f", "compute_99", "compute_999", "sm_90",
        "-arch=compute_90", "compute_90/../", "compute_90,compute_100",
        "compute_90\textra", "COMPUTE_90"
    };
    static const char *compatibility_observations[] = {
        "compute_75 ", "compute_75\t", "compute_75\n", "compute_75\r",
        "compute_75\f", "compute_75\v", "compute_75  ", "compute_75 \t\r\n"
    };

    for (size_t i = 0; i < sizeof(supported) / sizeof(supported[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "supported_%s", supported[i]);
        emit_case(name, (const unsigned char *)supported[i], strlen(supported[i]), 1,
                  &semantic_failures);
    }
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "unsupported_%zu", i);
        emit_case(name, (const unsigned char *)unsupported[i], strlen(unsupported[i]), 0,
                  &semantic_failures);
    }
    for (size_t i = 0; i < sizeof(compatibility_observations) / sizeof(compatibility_observations[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "compatibility_whitespace_%zu", i);
        emit_case(name, (const unsigned char *)compatibility_observations[i],
                  strlen(compatibility_observations[i]), -1, &semantic_failures);
    }

    static const size_t guarded_lengths[] = {
        1, 7, 8, 9, 15, 31, 32, 63, 64, 127, 128, 255, 256, 1023, 4095,
        4096, 65535, 1048576
    };
    for (size_t i = 0; i < sizeof(guarded_lengths) / sizeof(guarded_lengths[0]); i++) {
        struct guarded_string g = make_guarded(guarded_lengths[i]);
        char name[64];
        snprintf(name, sizeof(name), "guarded_len_%zu", g.len);
        emit_case(name, g.s, g.len, 0, &semantic_failures);
        free_guarded(&g);
    }

    unsigned char high80[65];
    unsigned char highff[65];
    memset(high80, 0x80, sizeof(high80) - 1);
    memset(highff, 0xff, sizeof(highff) - 1);
    high80[sizeof(high80) - 1] = 0;
    highff[sizeof(highff) - 1] = 0;
    emit_case("highbyte_80", high80, sizeof(high80) - 1, 0, &semantic_failures);
    emit_case("highbyte_ff", highff, sizeof(highff) - 1, 0, &semantic_failures);

    emit_guarded_output_case("guarded_output_supported", "compute_121f", 1,
                             &semantic_failures);
    emit_guarded_output_case("guarded_output_unsupported", "compute_999", 0,
                             &semantic_failures);

    static const char *concurrent_inputs[] = {
        "compute_75", "compute_90", "compute_121f", "compute_999", "compute_90A", ""
    };
    struct baseline base[sizeof(concurrent_inputs) / sizeof(concurrent_inputs[0])];
    for (size_t i = 0; i < sizeof(base) / sizeof(base[0]); i++) {
        base[i].s = concurrent_inputs[i];
        base[i].major = 0x61616161;
        base[i].rc = g_llvm_version(base[i].s, &base[i].major);
    }

    enum { THREADS = 8, ITERATIONS = 5000 };
    pthread_t threads[THREADS];
    struct thread_arg args[THREADS];
    atomic_store_explicit(&g_mismatches, 0, memory_order_relaxed);
    for (unsigned i = 0; i < THREADS; i++) {
        args[i].base = base;
        args[i].count = sizeof(base) / sizeof(base[0]);
        args[i].iterations = ITERATIONS;
        args[i].id = i;
        int prc = pthread_create(&threads[i], NULL, thread_main, &args[i]);
        if (prc != 0) {
            fprintf(stderr, "pthread_create: %s\n", strerror(prc));
            return 3;
        }
    }
    for (unsigned i = 0; i < THREADS; i++) {
        int prc = pthread_join(threads[i], NULL);
        if (prc != 0) {
            fprintf(stderr, "pthread_join: %s\n", strerror(prc));
            return 3;
        }
    }
    unsigned long mismatches = atomic_load_explicit(&g_mismatches, memory_order_relaxed);
    printf("{\"concurrency\":{\"threads\":%d,\"iterations_per_thread\":%d,"
           "\"mismatches\":%lu}}\n", THREADS, ITERATIONS, mismatches);
    if (mismatches != 0) semantic_failures++;

    printf("{\"summary\":{\"semantic_failures\":%d}}\n", semantic_failures);
    return semantic_failures ? 10 : 0;
}

static int run_load_cycles(const char *library, unsigned cycles) {
    for (unsigned i = 0; i < cycles; i++) {
        void *handle = dlopen(library, RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            fprintf(stderr, "dlopen(%s) cycle %u: %s\n", library, i, dlerror());
            return 2;
        }
        if (dlclose(handle) != 0) {
            fprintf(stderr, "dlclose cycle %u: %s\n", i, dlerror());
            return 2;
        }
    }
    printf("{\"load_cycles\":%u}\n", cycles);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s /absolute/path/to/libnvvm.so [suite|load-only|load-loop]\n", argv[0]);
        return 2;
    }
    const char *mode = argc == 3 ? argv[2] : "suite";
    if (strcmp(mode, "load-only") == 0) return run_load_cycles(argv[1], 1);
    if (strcmp(mode, "load-loop") == 0) return run_load_cycles(argv[1], 100);
    if (strcmp(mode, "suite") != 0) {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "dlopen(%s): %s\n", argv[1], dlerror());
        return 2;
    }
    dlerror();
    *(void **)(&g_llvm_version) = dlsym(handle, "nvvmLLVMVersion");
    const char *e = dlerror();
    if (e || !g_llvm_version) {
        fprintf(stderr, "dlsym(nvvmLLVMVersion): %s\n", e ? e : "missing");
        return 2;
    }
    *(void **)(&g_error_string) = dlsym(handle, "nvvmGetErrorString");
    (void)dlerror();
    nvvm_version_fn version = NULL;
    *(void **)(&version) = dlsym(handle, "nvvmVersion");
    (void)dlerror();
    if (version) {
        int major = -1, minor = -1;
        int rc = version(&major, &minor);
        printf("{\"nvvm_version\":{\"rc\":%d,\"major\":%d,\"minor\":%d,\"error\":\"%s\"}}\n",
               rc, major, minor, err_name(rc));
    }
    int rc = run_suite();
    if (dlclose(handle) != 0) fprintf(stderr, "dlclose: %s\n", dlerror());
    return rc;
}
