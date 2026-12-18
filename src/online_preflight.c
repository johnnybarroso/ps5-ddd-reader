/*
 * DDD Sony Online Pairing — v0.1.0
 *
 * Safe network preflight only. This payload does NOT authenticate to Sony,
 * submit a drive-registration request, download firmware, or invoke an updater.
 * It performs DNS resolution and a TCP connection test to the public
 * PlayStation website on port 443. This is NOT the DDD registration endpoint.
 *
 * A successful result proves only basic network reachability.
 */
#include <errno.h>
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

static int tcp_reachability_check(const char *host, const char *port,
                                  char *detail, size_t detail_size)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *it;
    int gai;
    int last_errno = 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    gai = getaddrinfo(host, port, &hints, &result);
    if (gai != 0) {
        (void)snprintf(detail, detail_size, "DNS resolution failed: %s",
                       gai_strerror(gai));
        return -1;
    }

    for (it = result; it != NULL; it = it->ai_next) {
        int fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }

        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            (void)close(fd);
            freeaddrinfo(result);
            (void)snprintf(detail, detail_size,
                           "TCP connection to %s:%s succeeded", host, port);
            return 0;
        }

        last_errno = errno;
        (void)close(fd);
    }

    freeaddrinfo(result);
    (void)snprintf(detail, detail_size, "TCP connection failed: errno=%d (%s)",
                   last_errno, last_errno ? strerror(last_errno) : "unknown");
    return -1;
}

int main(void)
{
    char detail[256];
    char message[512];
    uint32_t fw = kernel_get_fw_version();

    (void)printf("DDD Sony Online Pairing preflight v0.1.0\n");
    (void)printf("Installed firmware code: 0x%08x\n", fw);
    (void)printf("Update policy: this payload contains no updater or PUP code.\n");

    if (tcp_reachability_check("www.playstation.com", "443",
                               detail, sizeof(detail)) == 0) {
        (void)snprintf(message, sizeof(message),
                       "Network preflight: PASS. %s. This is not Sony DDD authentication.",
                       detail);
        (void)printf("%s\n", message);
        notify_user(message);
        return 0;
    }

    (void)snprintf(message, sizeof(message),
                   "Network preflight: FAIL. %s", detail);
    (void)printf("%s\n", message);
    notify_user(message);
    return 1;
}
