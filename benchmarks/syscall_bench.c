#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

/*
 * Microbenchmark measuring per-iteration open("/proc/version", O_RDONLY) + read + close
 * latency over N iterations (default 200000) to quantify kernel syscall overhead of eBPF sensors.
 */
int main(int argc, char **argv) {
    long iters = 200000;
    if (argc > 1) {
        long parsed = atol(argv[1]);
        if (parsed > 0) iters = parsed;
    }

    char buf[64];
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (long i = 0; i < iters; i++) {
        int fd = open("/proc/version", O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, buf, sizeof(buf));
            (void)n;
            close(fd);
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);

    double elapsed_us = (double)(t1.tv_sec - t0.tv_sec) * 1e6 +
                        (double)(t1.tv_nsec - t0.tv_nsec) / 1e3;
    printf("%.4f\n", elapsed_us / (double)iters);
    return 0;
}
