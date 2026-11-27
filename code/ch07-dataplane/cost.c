// What does a confidential VM make slower?  Times four things:
//   cpuid     an instruction the hypervisor normally answers
//   getppid   a system call (stays inside the VM)
//   memcpy    bulk memory traffic (goes through the encryption engine)
//   chase     random memory reads that miss the caches
// Usage: ./cost [huge]   ("huge" asks for 2 MiB pages for the chase)
#include <cpuid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    int huge = argc > 1 && strcmp(argv[1], "huge") == 0;
    unsigned a, b, c, d;
    int n = 200000;
    double t = now();
    for (int i = 0; i < n; i++) __cpuid(1, a, b, c, d);
    printf("cpuid    %8.0f ns each\n", (now() - t) / n * 1e9);

    t = now();
    for (int i = 0; i < n; i++) getppid();
    printf("getppid  %8.0f ns each\n", (now() - t) / n * 1e9);

    size_t sz = 256 << 20;
    char *src = malloc(sz), *dst = malloc(sz);
    memset(src, 1, sz); memset(dst, 0, sz);
    t = now();
    for (int i = 0; i < 8; i++) memcpy(dst, src, sz);
    printf("memcpy   %8.2f GB/s\n", 8.0 * sz / (now() - t) / 1e9);

    // A random cycle through 1 GiB, one pointer per 64-byte line.
    size_t lines = (1UL << 30) / 64, *next = aligned_alloc(1 << 21, 1UL << 30);
    if (huge) madvise(next, 1UL << 30, MADV_HUGEPAGE);
    size_t *order = malloc(lines * sizeof *order);
    for (size_t i = 0; i < lines; i++) order[i] = i;
    srand(1);
    for (size_t i = lines - 1; i > 0; i--) {
        size_t j = ((size_t)rand() << 16 ^ rand()) % (i + 1), x = order[i];
        order[i] = order[j]; order[j] = x;
    }
    for (size_t i = 0; i < lines; i++)
        next[order[i] * 8] = order[(i + 1) % lines] * 8;
    size_t p = 0, steps = 20000000;
    t = now();
    for (size_t i = 0; i < steps; i++) p = next[p];
    printf("chase    %8.1f ns per read (%s pages, %zu)\n",
           (now() - t) / steps * 1e9, huge ? "2 MiB" : "4 KiB", p % 2);
    return 0;
}
