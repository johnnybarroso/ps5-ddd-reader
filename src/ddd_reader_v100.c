#define _POSIX_C_SOURCE 200112L

/*
 * DDD Reader v1.0.0 — read-only driver/drive diagnostics for PS5 FW 13.40.
 *
 * Performs only:
 *   - firmware identification;
 *   - read-only DDD nonce and pairing-status queries;
 *   - CAM SCSI inquiry/read sequence used by ShellCore to retrieve the
 *     original optical-drive certificate (commands 0xA3 and 0xA4).
 *
 * Does NOT submit a registration request, contact Sony, validate a pairing
 * response, modify pairing state, delete/unpair, alter credentials, or update
 * firmware. It reports the certificate marker/length, never its contents.
 *
 * CAM CCB layout/fields and command sequence are reconstructed from the
 * corresponding ShellCore routines. This remains an experimental diagnostic.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <ps5/kernel.h>
typedef struct { char reserved[45]; char message[3075]; } notify_request_t;
extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
static void notify_user(const char *message) { notify_request_t req; memset(&req, 0, sizeof(req)); (void)snprintf(req.message, sizeof(req.message), "%s", message); (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0); }

#define DDD_GET_NONCE          0xC0284401UL
#define DDD_GET_PAIRING_STATUS 0xC0284406UL
#define CAMIOCOMMAND           0xC4E01902UL
#define CAM_CCB_SIZE           0x4E0
#define CAM_DATA_SIZE          0x4000

typedef struct {
    uint32_t reserved0;
    int32_t input_size;
    void *input_buffer;
    int32_t output_size;
    uint32_t align_pad;
    void *output_buffer;
    uint32_t driver_result;
    uint32_t reserved_tail;
} ddd_ioctl_arg_t;

_Static_assert(sizeof(ddd_ioctl_arg_t) == 0x28, "bad DDD ioctl envelope");

static const char *status_name(uint32_t s)
{
    static const char *names[] = {
        "PAIRED", "PAIRED_TO_ANOTHER", "NOT_PAIRED",
        "REGISTER_INCOMPLETE", "DELETE_INCOMPLETE",
        "FACTORY_PAIRED", "FACTORY_PAIRED_TO_ANOTHER"
    };
    return s < 7 ? names[s] : "UNKNOWN";
}

static int ddd_query(uint32_t cmd, void *out, uint32_t out_len,
                     uint32_t *driver_result, int *sys_errno)
{
    ddd_ioctl_arg_t a;
    int fd, rc;
    memset(&a, 0, sizeof(a));
    a.output_size = (int32_t)out_len;
    a.output_buffer = out;

    fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) { *sys_errno = errno; return -1; }
    errno = 0;
    rc = ioctl(fd, cmd, &a);
    *sys_errno = rc < 0 ? errno : 0;
    *driver_result = a.driver_result;
    close(fd);
    return rc;
}

static int cam_command(int fd, const uint8_t *cdb,
                       void *data, uint32_t data_len, uint32_t flags,
                       uint32_t *sense_code, uint32_t *cam_status)
{
    uint8_t *ccb = NULL;
    int rc = -1;
    if (posix_memalign((void **)&ccb, 32, CAM_CCB_SIZE) != 0)
        return -2;
    memset(ccb, 0, CAM_CCB_SIZE);

    /* CAM CCB fields set by ShellCore's CAM passthrough routine. */
    *(uint32_t *)(ccb + 0x50) = 0x901;
    *(uint32_t *)(ccb + 0x74) = 0;
    *(uint32_t *)(ccb + 0x40) = 0;
    *(uint64_t *)(ccb + 0x48) = 0;
    *(uint32_t *)(ccb + 0xB0) = 10000;
    *(uint64_t *)(ccb + 0xD8) = (uint64_t)(uintptr_t)data;
    *(uint32_t *)(ccb + 0xE0) = data_len;
    *(uint16_t *)(ccb + 0x1E0) = 0x0CFC;
    ccb[0x20A] = 0x20;
    *(uint32_t *)(ccb + 0x70) = flags | 0x10400;
    memcpy(ccb + 0x1F0, cdb, 8);
    memcpy(ccb + 0x1F8, cdb + 8, 4);

    errno = 0;
    rc = ioctl(fd, CAMIOCOMMAND, ccb);
    if (rc == 0) {
        uint32_t st = *(uint32_t *)(ccb + 0x54);
        *cam_status = st;
        *sense_code = 0;
        if ((st & 0x3F) != 1 && (st & 0xBF) == 0x8C && ccb[0x1E4] == 2) {
            uint32_t key = ccb[0xE4] & 0x7F;
            uint32_t asc = ccb[0xE6] & 0xFF;
            uint32_t ascq = ccb[0xE7] & 0xFF;
            *sense_code = (key << 16) | (asc << 8) | ascq;
        }
    }
    free(ccb);
    return rc;
}

static int read_drive_certificate(uint8_t cert[224], char *detail, size_t n)
{
    int fd = open("/dev/cd0", O_RDWR);
    uint8_t *data = NULL;
    uint8_t cdb1[12] = {0xA3, 0, 0, 0, 0, 0, 0, 0xE0, 0, 0x14, 0x2A, 0};
    uint8_t cdb2[12] = {0xA4, 0, 0, 0, 0, 0, 0, 0xE0, 0, 0xE4, 0x2A, 0};
    uint32_t sense = 0, camst = 0;
    int rc = -1;

    if (fd < 0) {
        snprintf(detail, n, "open /dev/cd0: errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    if (posix_memalign((void **)&data, 0x4000, CAM_DATA_SIZE) != 0) {
        snprintf(detail, n, "aligned CAM buffer allocation failed");
        close(fd);
        return -1;
    }
    memset(data, 0, CAM_DATA_SIZE);

    rc = cam_command(fd, cdb1, data, 0x14, 0x80, &sense, &camst);
    if (rc != 0 || (camst & 0x3F) != 1) {
        snprintf(detail, n, "SCSI 0xA3 failed: ioctl=%d errno=%d CAM=0x%08x sense=0x%06x",
                 rc, errno, camst, sense);
        goto done;
    }

    memset(data, 0, CAM_DATA_SIZE);
    rc = cam_command(fd, cdb2, data, 0xE4, 0x40, &sense, &camst);
    if (rc != 0 || (camst & 0x3F) != 1) {
        snprintf(detail, n, "SCSI 0xA4 failed: ioctl=%d errno=%d CAM=0x%08x sense=0x%06x",
                 rc, errno, camst, sense);
        goto done;
    }

    if (data[1] != 0xE2) {
        snprintf(detail, n, "drive certificate marker mismatch: data[1]=0x%02x", data[1]);
        rc = -3;
        goto done;
    }

    /* ShellCore copies 0xE0 bytes from the returned data blocks. */
    for (unsigned i = 0; i < 28; ++i) {
        unsigned block = i / 4;
        unsigned off = 4 + (i % 4) * 8;
        memcpy(cert + i * 8, data + block * 32 + off, 8);
    }
    snprintf(detail, n, "drive certificate read PASS (marker 0xE2; 224 bytes)");
    rc = 0;

done:
    free(data);
    close(fd);
    return rc;
}

int main(void)
{
    uint64_t fw = (uint64_t)kernel_get_fw_version();
    uint8_t nonce[16] = {0}, cert[224] = {0};
    uint32_t driver = 0, status = UINT32_MAX;
    int e = 0, rc;
    char cert_detail[256] = {0};
    char notification[1024];

    notify_user("DDD Reader v1.0.1 iniciado: diagnóstico somente leitura.");
    printf("DDD Reader v1.0.1 — READ-ONLY DIAGNOSTIC\n");
    printf("Firmware code: 0x%llx\n", (unsigned long long)fw);
    if (fw != 0x134000002ULL)
        printf("NOTICE: observed firmware differs from expected 13.40 code 0x134000002\n");

    rc = ddd_query(DDD_GET_NONCE, nonce, sizeof(nonce), &driver, &e);
    printf("Nonce: %s (ioctl=%d errno=%d driver=0x%08x)\n",
           rc == 0 && driver == 0 ? "PASS" : "FAIL", rc, e, driver);

    driver = 0;
    rc = ddd_query(DDD_GET_PAIRING_STATUS, &status, sizeof(status), &driver, &e);
    if (rc == 0 && driver == 0)
        printf("Pairing status: %u (%s)\n", status, status_name(status));
    else
        printf("Pairing status: FAIL (ioctl=%d errno=%d driver=0x%08x)\n", rc, e, driver);

    rc = read_drive_certificate(cert, cert_detail, sizeof(cert_detail));
    printf("Drive certificate: %s\n", cert_detail);
    printf("RESULT: diagnostics only; no registration or pairing state changed.\n");
    (void)snprintf(notification, sizeof(notification), "DDD Reader v1.0.1 concluído. Status=%u (%s). Certificado: %s", status, status_name(status), cert_detail);
    notify_user(notification);
    return (rc == 0) ? 0 : 1;
}
