/*
 * PS5 DDD Reader — offline readiness probe v0.4.0
 *
 * Scope:
 * - Opens /dev/ddd.
 * - Performs nonce acquisition (0xC0284401) followed by the read-only status query (0xC0284406).
 * - Reports syscall errors, driver result and pairing state.
 *
 * This is NOT a pairing/activation payload. It does not register/unpair a
 * drive, forge credentials, patch ShellCore, or write persistent state.
 */
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <ps5/kernel.h>

typedef struct {
    char reserved[45];
    char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

#define DDD_GET_NONCE 0xC0284401UL
#define DDD_GET_PAIRING_STATUS 0xC0284406UL

/*
 * 0x28-byte argument envelope reconstructed from SceShellCore and cross-
 * checked against the independent ddd_status implementation.
 *
 * Native x86-64 alignment intentionally places out_buffer at 0x18.
 */
typedef struct {
    uint32_t reserved0;       /* 0x00 */
    int32_t  input_size;      /* 0x04 */
    void    *input_buffer;    /* 0x08 */
    int32_t  output_size;     /* 0x10 */
    /* compiler alignment padding at 0x14 */
    void    *output_buffer;   /* 0x18 */
    uint32_t driver_result;   /* 0x20 */
    uint32_t reserved_tail;   /* 0x24 */
} ddd_ioctl_arg_t;

_Static_assert(sizeof(ddd_ioctl_arg_t) == 0x28, "DDD ioctl argument must be 0x28 bytes");
_Static_assert(offsetof(ddd_ioctl_arg_t, input_size) == 0x04, "bad input_size offset");
_Static_assert(offsetof(ddd_ioctl_arg_t, input_buffer) == 0x08, "bad input_buffer offset");
_Static_assert(offsetof(ddd_ioctl_arg_t, output_size) == 0x10, "bad output_size offset");
_Static_assert(offsetof(ddd_ioctl_arg_t, output_buffer) == 0x18, "bad output_buffer offset");
_Static_assert(offsetof(ddd_ioctl_arg_t, driver_result) == 0x20, "bad driver_result offset");

static const char *pairing_status_name(uint32_t status)
{
    static const char *const names[] = {
        "PAIRED",
        "PAIRED_TO_ANOTHER",
        "NOT_PAIRED",
        "REGISTER_INCOMPLETE",
        "DELETE_INCOMPLETE",
        "FACTORY_PAIRED",
        "FACTORY_PAIRED_TO_ANOTHER"
    };

    return status < (sizeof(names) / sizeof(names[0])) ? names[status] : "UNKNOWN";
}

/*
 * The public reference implementation uses this process-local credential
 * setup to access /dev/ddd from a homebrew payload. No persistent device
 * storage is modified; process credentials disappear when this payload exits.
 */
static int prepare_device_access(char *error, size_t error_size)
{
    const pid_t pid = getpid();
    uint8_t caps[16];

    if (kernel_get_ucred_caps(pid, caps) != 0) {
        (void)snprintf(error, error_size, "kernel_get_ucred_caps failed");
        return -1;
    }

    if (kernel_set_ucred_authid(pid, 0x4800000000000010ULL) != 0) {
        (void)snprintf(error, error_size, "kernel_set_ucred_authid failed");
        return -1;
    }

    caps[7] |= 0x40;
    if (kernel_set_ucred_caps(pid, caps) != 0) {
        (void)snprintf(error, error_size, "kernel_set_ucred_caps failed");
        return -1;
    }

    /* Best effort, matching the public reference; ioctl result remains authoritative. */
    (void)setuid(0);
    return 0;
}

static int query_nonce(int fd, uint8_t nonce[16], uint32_t *driver_result_out, int *saved_errno)
{
    ddd_ioctl_arg_t arg;
    int rc;
    memset(&arg, 0, sizeof(arg));
    arg.input_size = 0;
    arg.input_buffer = NULL;
    arg.output_size = 16;
    arg.output_buffer = nonce;
    errno = 0;
    rc = ioctl(fd, DDD_GET_NONCE, &arg);
    *saved_errno = rc < 0 ? errno : 0;
    *driver_result_out = arg.driver_result;
    return rc;
}

static int query_pairing_status(int fd, uint32_t *status_out,
                                uint32_t *driver_result_out, int *saved_errno)
{
    ddd_ioctl_arg_t arg;
    uint32_t status = UINT32_MAX;
    int rc;

    memset(&arg, 0, sizeof(arg));
    arg.input_size = 0;
    arg.input_buffer = NULL;
    arg.output_size = (int32_t)sizeof(status);
    arg.output_buffer = &status;

    errno = 0;
    rc = ioctl(fd, DDD_GET_PAIRING_STATUS, &arg);
    *saved_errno = rc < 0 ? errno : 0;
    *driver_result_out = arg.driver_result;
    *status_out = status;

    return rc;
}

static void notify_user(const char *message)
{
    notify_request_t req;

    memset(&req, 0, sizeof(req));
    (void)snprintf(req.message, sizeof(req.message), "%s", message);
    (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

int main(void)
{
    char message[1024];
    char access_error[160] = {0};
    const uint32_t firmware = kernel_get_fw_version();
    uint8_t nonce[16] = {0};
    uint32_t pairing_status = UINT32_MAX;
    uint32_t driver_result = UINT32_MAX;
    int ioctl_errno = 0;
    int fd;
    int rc;

    (void)printf("PS5 DDD Reader offline readiness probe v0.4.0\n");
    (void)printf("Payload SDK kernel firmware code: 0x%08x\n", firmware);

    if (prepare_device_access(access_error, sizeof(access_error)) != 0) {
        (void)snprintf(message, sizeof(message),
                       "DDD v0.4.0: access preparation failed: %s", access_error);
        (void)printf("%s\n", message);
        notify_user(message);
        return 1;
    }

    fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) {
        const int err = errno;
        (void)snprintf(message, sizeof(message),
                       "DDD v0.3.0: open /dev/ddd failed: errno=%d (%s)",
                       err, strerror(err));
        (void)printf("%s\n", message);
        notify_user(message);
        return 1;
    }

    rc = query_nonce(fd, nonce, &driver_result, &ioctl_errno);
    if (rc < 0 || driver_result != 0) {
        const int e = ioctl_errno;
        (void)close(fd);
        (void)snprintf(message, sizeof(message),
                       "DDD v0.3.0: nonce ioctl failed: rc=%d errno=%d (%s) driver=0x%08x",
                       rc, e, e ? strerror(e) : "none", driver_result);
        (void)printf("%s\\n", message);
        notify_user(message);
        return 1;
    }

    driver_result = UINT32_MAX;
    rc = query_pairing_status(fd, &pairing_status, &driver_result, &ioctl_errno);
    (void)close(fd);

    if (rc < 0) {
        (void)snprintf(message, sizeof(message),
                       "DDD v0.3.0: status ioctl failed: errno=%d (%s)",
                       ioctl_errno, strerror(ioctl_errno));
        (void)printf("%s\n", message);
        notify_user(message);
        return 1;
    }

    if (driver_result != 0) {
        (void)snprintf(message, sizeof(message),
                       "DDD v0.3.0: driver returned 0x%08x", driver_result);
        (void)printf("%s\n", message);
        notify_user(message);
        return 1;
    }

    if (pairing_status > 6) {
        (void)snprintf(message, sizeof(message),
                       "DDD v0.3.0: invalid status value 0x%08x", pairing_status);
        (void)printf("%s\n", message);
        notify_user(message);
        return 1;
    }

    (void)snprintf(message, sizeof(message),
                   "Offline readiness: nonce acquired; pairing status %u (%s) | FW code: 0x%08x",
                   pairing_status, pairing_status_name(pairing_status), firmware);
    (void)printf("%s\n", message);
    notify_user(message);
    return 0;
}
