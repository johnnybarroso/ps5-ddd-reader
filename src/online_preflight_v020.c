/*
 * DDD Sony Online Pairing — diagnostic preflight v0.2.0
 *
 * Read-only diagnostics:
 *  - reports the installed firmware code;
 *  - resolves www.playstation.com and tests TCP/443 reachability;
 *  - attempts to open /dev/ddd and immediately closes it (no IOCTLs).
 *
 * This is NOT a pairing/activation payload. It does not authenticate to Sony,
 * submit a registration request, read/write drive certificates, invoke any
 * DDD registration/deletion IOCTL, download firmware, or invoke an updater.
 */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <ps5/kernel.h>

typedef struct {
    char reserved[45];
    char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

static void notify_user(const char *message)
{
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    (void)snprintf(req.message, sizeof(req.message), "%s", message);
    (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static int network_check(char *detail, size_t detail_size)
{
    struct addrinfo hints, *result = NULL, *it;
    int gai, last_errno = 0, resolved = 0, connected = 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    gai = getaddrinfo("www.playstation.com", "443", &hints, &result);
    if (gai != 0) {
        (void)snprintf(detail, detail_size, "DNS FAIL: %s", gai_strerror(gai));
        return -1;
    }

    for (it = result; it != NULL; it = it->ai_next) {
        char host[NI_MAXHOST];
        int fd;
        resolved++;
        if (getnameinfo(it->ai_addr, it->ai_addrlen, host, sizeof(host),
                        NULL, 0, NI_NUMERICHOST) == 0) {
            (void)printf("DNS address %d: %s (family=%s)\n", resolved, host,
                         it->ai_family == AF_INET6 ? "IPv6" :
                         it->ai_family == AF_INET ? "IPv4" : "other");
        }

        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            connected++;
            (void)close(fd);
            break;
        }
        last_errno = errno;
        (void)close(fd);
    }
    freeaddrinfo(result);

    if (connected) {
        (void)snprintf(detail, detail_size,
                       "DNS PASS (%d address(es)); TCP/443 PASS", resolved);
        return 0;
    }
    (void)snprintf(detail, detail_size,
                   "DNS PASS (%d address(es)); TCP/443 FAIL: errno=%d (%s)",
                   resolved, last_errno, last_errno ? strerror(last_errno) : "unknown");
    return -1;
}

static int ddd_device_open_check(char *detail, size_t detail_size)
{
    int fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) {
        int e = errno;
        (void)snprintf(detail, detail_size,
                       "OPEN /dev/ddd FAIL: errno=%d (%s)", e, strerror(e));
        return -1;
    }
    (void)close(fd);
    (void)snprintf(detail, detail_size,
                   "OPEN /dev/ddd PASS (opened and closed; no IOCTL issued)");
    return 0;
}

int main(void)
{
    char net[256], ddd[256], message[768];
    uint32_t fw = kernel_get_fw_version();
    int net_rc, ddd_rc;

    (void)printf("DDD Sony Online Pairing diagnostic preflight v0.2.0\n");
    (void)printf("Firmware code: 0x%08x\n", fw);
    (void)printf("Firmware policy: no PUP, updater, or firmware modification.\n");

    net_rc = network_check(net, sizeof(net));
    ddd_rc = ddd_device_open_check(ddd, sizeof(ddd));

    (void)printf("%s\n%s\n", net, ddd);
    (void)snprintf(message, sizeof(message),
                   "DDD v0.2.0 | FW 0x%08x | %s | %s | NO PAIRING ATTEMPTED",
                   fw, net, ddd);
    notify_user(message);

    return (net_rc == 0 && ddd_rc == 0) ? 0 : 1;
}
