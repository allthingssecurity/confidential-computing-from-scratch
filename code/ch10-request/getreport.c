// Ask the AMD security processor for an attestation report, the way the
// kernel's configfs interface does underneath: one ioctl on /dev/sev-guest.
// Usage: sudo ./getreport "64 bytes of your data" report.bin
#include <fcntl.h>
#include <linux/sev-guest.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s TEXT OUT\n", argv[0]);
        return 2;
    }
    struct snp_report_req req = {0};
    size_t n = strlen(argv[1]);
    memcpy(req.user_data, argv[1], n < 64 ? n : 64);
    req.vmpl = 0;                     // the privilege level we run at

    struct snp_report_resp resp = {0};
    struct snp_guest_request_ioctl io = {
        .msg_version = 1,
        .req_data = (uint64_t)&req,
        .resp_data = (uint64_t)&resp,
    };

    int fd = open("/dev/sev-guest", O_RDWR);
    if (fd < 0) { perror("/dev/sev-guest"); return 1; }
    if (ioctl(fd, SNP_GET_REPORT, &io) < 0) {
        fprintf(stderr, "SNP_GET_REPORT: %m (firmware error %#x)\n",
                io.fw_error);
        return 1;
    }
    // The firmware's answer: status, size, 24 reserved bytes, report.
    uint32_t status, size;
    memcpy(&status, resp.data, 4);
    memcpy(&size, resp.data + 4, 4);
    printf("status %u, report %u bytes\n", status, size);

    FILE *f = fopen(argv[2], "wb");
    fwrite(resp.data + 32, 1, size, f);
    fclose(f);
    return status != 0;
}
