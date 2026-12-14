#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/types.h>
#include <unistd.h>

extern char **environ;

int main(void) {
    printf("UID=%ld EUID=%ld GID=%ld EGID=%ld AT_SECURE=%lu PID=%ld PPID=%ld\n",
           (long)getuid(), (long)geteuid(), (long)getgid(), (long)getegid(),
           getauxval(AT_SECURE), (long)getpid(), (long)getppid());

    for (char **e = environ; *e; ++e) {
        if (!strncmp(*e, "LD_", 3) || !strncmp(*e, "NV_", 3) || !strncmp(*e, "CUDA_", 5))
            printf("ENV=%s\n", *e);
    }

    FILE *maps = fopen("/proc/self/maps", "re");
    if (maps) {
        char line[4096];
        while (fgets(line, sizeof(line), maps)) {
            if (strcasestr(line, "sanit") || strcasestr(line, "nvidia") || strcasestr(line, "inject"))
                printf("MAP=%s", line);
        }
        fclose(maps);
    }
    return 0;
}
