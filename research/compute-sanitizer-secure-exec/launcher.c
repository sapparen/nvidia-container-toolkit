#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    printf("LAUNCHER_UID=%ld LAUNCHER_EUID=%ld PID=%ld CHILD=%s\n",
           (long)getuid(), (long)geteuid(), (long)getpid(), argv[1]);
    fflush(stdout);
    char *const child_argv[] = {argv[1], NULL};
    execv(argv[1], child_argv);
    perror("execv");
    return errno ? errno : 127;
}
