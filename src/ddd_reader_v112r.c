/*
 * DDD Reader v1.1.2-R — process/notification stability probe.
 *
 * SAFETY SCOPE:
 *   - Sends one user notification.
 *   - Writes one static diagnostic line to stdout.
 *   - Returns normally.
 *
 * Intentionally does NOT:
 *   - call kernel_get_fw_version or any kernel export;
 *   - open /dev/ddd, /dev/xpt0, /dev/pass*, or /dev/cd0;
 *   - issue ioctl(), CAM CCBs, SCSI commands, or pairing requests;
 *   - allocate heap memory or dereference externally supplied pointers.
 *
 * This build isolates payload loading, entry-point execution, notification,
 * stdout logging, and clean return. It is not a drive test.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <ps5/kernel.h>

typedef struct {
    char reserved[45];
    char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

static int notify_user(const char *message)
{
    notify_request_t request;
    memset(&request, 0, sizeof(request));
    (void)snprintf(request.message, sizeof(request.message), "%s", message);
    return sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
}

int main(void)
{
    int notification_result;

    notification_result = notify_user(
        "DDD Reader v1.1.2-R: stability probe iniciado; nenhum acesso CAM/SCSI/DDD."
    );

    printf("DDD Reader v1.1.2-R — STABILITY PROBE\n");
    printf("CAM: not accessed\n");
    printf("SCSI: no command submitted\n");
    printf("DDD ioctl: not accessed\n");
    printf("Notification API result: %d\n", notification_result);
    printf("RESULT: probe completed; no drive operation was performed.\n");

    return 0;
}
