// Ask the CPU what memory encryption it offers this VM.
// AMD: CPUID leaf 0x8000001F.  Intel TDX: CPUID leaf 0x21.
#include <cpuid.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    unsigned a, b, c, d;
    __cpuid(0, a, b, c, d);
    char vendor[13];
    memcpy(vendor, &b, 4); memcpy(vendor + 4, &d, 4);
    memcpy(vendor + 8, &c, 4); vendor[12] = 0;
    printf("CPU vendor:        %s\n", vendor);

    if (strcmp(vendor, "AuthenticAMD") == 0) {
        __cpuid(0x8000001F, a, b, c, d);
        printf("SME  (host memory encryption):  %u\n", a & 1);
        printf("SEV  (encrypted VM):            %u\n", (a >> 1) & 1);
        printf("SEV-ES (encrypted registers):   %u\n", (a >> 3) & 1);
        printf("SEV-SNP (integrity):            %u\n", (a >> 4) & 1);
        printf("encryption bit (C-bit):         %u\n", b & 0x3f);
        printf("address bits lost to it:        %u\n", (b >> 6) & 0x3f);
        printf("key slots for encrypted VMs:    %u\n", c);
    } else {
        char sig[13];
        __cpuid_count(0x21, 0, a, b, c, d);
        memcpy(sig, &b, 4); memcpy(sig + 4, &d, 4);
        memcpy(sig + 8, &c, 4); sig[12] = 0;
        printf("leaf 0x21 says:    \"%s\"\n", sig);
    }
    return 0;
}
