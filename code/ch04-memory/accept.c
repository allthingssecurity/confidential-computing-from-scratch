// Touch N MiB of fresh memory and watch "Unaccepted" in /proc/meminfo.
// A confidential VM's memory must be accepted (validated) by the guest
// before first use; Linux does it lazily, the first time a page is needed.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static long unaccepted_kb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long kb = -1;
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "Unaccepted: %ld kB", &kb) == 1) break;
    if (f) fclose(f);
    return kb;
}

int main(int argc, char **argv) {
    long mib = argc > 1 ? atol(argv[1]) : 512;
    printf("Unaccepted before: %7ld kB\n", unaccepted_kb());
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    char *p = malloc(mib << 20);
    if (!p) return 1;
    for (long i = 0; i < mib << 20; i += 4096)
        ((volatile char *)p)[i] = 1;  // touch every page
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    printf("touched %ld MiB in %.0f ms\n", mib, ms);
    printf("Unaccepted after:  %7ld kB\n", unaccepted_kb());
    free(p);
    return 0;
}
