/*
 * PS5 DDD Reader — diagnostic probe v0.1.0
 *
 * READ-ONLY ONLY:
 * - Attempts O_RDONLY | O_NONBLOCK opens of /dev/ddd and /dev/cd0.
 * - Reports errno values through a PS5 system notification.
 *
 * It does NOT pair/unpair, issue SBL registration/deletion ioctls,
 * write NVRAM, patch ShellCore, or communicate with Sony services.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>

typedef struct {
    char reserved[45];
    char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

static void probe_device(const char *path, char *out, size_t out_len)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK);

    if (fd >= 0) {
        (void)snprintf(out, out_len, "%s: OPEN_OK (read-only)", path);
        (void)close(fd);
        return;
    }

    {
        const int err = errno;
        (void)snprintf(out, out_len, "%s: OPEN_FAILED errno=%d (%s)",
                       path, err, strerror(err));
    }
}

int main(void)
{
    notify_request_t req;
    char ddd[256];
    char cdrom[256];

    memset(&req, 0, sizeof(req));
    probe_device("/dev/ddd", ddd, sizeof(ddd));
    probe_device("/dev/cd0", cdrom, sizeof(cdrom));

    (void)snprintf(req.message, sizeof(req.message),
                   "PS5 DDD Reader v0.1.0 [READ-ONLY]\n%s\n%s\n"
                   "No pairing data or persistent state was changed.",
                   ddd, cdrom);

    return sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}
