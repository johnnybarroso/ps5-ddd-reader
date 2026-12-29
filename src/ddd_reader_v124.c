#define _DEFAULT_SOURCE 1
#ifndef __BSD_VISIBLE
#define __BSD_VISIBLE 1
#endif
#define _POSIX_C_SOURCE 200112L

/*
 * DDD Reader v1.2.4-rc.1 — protocol-aware read-only drive diagnostics.
 *
 * Probes:
 *   - DDD pairing status (read-only query);
 *   - CAM pass-through discovery and Path Inquiry;
 *   - Get Device Type;
 *   - device-protocol-aware ATA or SCSI diagnostics;
 *   - optical CDIO capability and TOC-header ioctls, read-only;
 *   - SCSI CHECK CONDITION/sense-aware result classification;
 *   - CAM path/device statistics and current transport settings.
 *
 * No DDD registration/deletion command is issued. CAM statistics and
 * XPT_GET_TRAN_SETTINGS are queried only; no SET_TRAN_SETTINGS, reset,
 * rescan, scan, or mechanism-control CCB is issued. No nonce or certificate
 * material is collected. No firmware, NVS, pairing state, or drive data is
 * written. No kernel/SceShellCore patch is performed.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/cdio.h>
#include <sys/types.h>
#include <sys/time.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <cam/cam.h>
#include <cam/cam_ccb.h>
#include <cam/scsi/scsi_pass.h>
#include <sys/ata.h>

#define DDD_GET_PAIRING_STATUS 0xC0284406UL

#define LOG_DIR          "/data/ddd_drive/logs"
#define LOG_PREFIX       "ddd_reader_v1.2.4-rc1"

#define DATA_GUARD_SIZE  32U
#define ATA_IDENT_SIZE   512U
#define INQUIRY_SIZE     96U
#define TOC_SIZE         36U
#define SENSE_PREVIEW    18U

typedef struct {
    char reserved[45];
    char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

static FILE *g_log;
static uint32_t g_sequence;

static void notify_user(const char *message)
{
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    (void)snprintf(req.message, sizeof(req.message), "%s", message);
    (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static void diag_printf(const char *fmt, ...)
{
    va_list ap, copy;
    va_start(ap, fmt);
    va_copy(copy, ap);
    (void)vprintf(fmt, ap);
    if (g_log != NULL) {
        (void)vfprintf(g_log, fmt, copy);
        (void)fflush(g_log);
    }
    va_end(copy);
    va_end(ap);
}

static void log_event(const char *fmt, ...)
{
    char body[1024];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    ++g_sequence;
    diag_printf("[%04u] %s\n", g_sequence, body);
}

static int open_log(char *path, size_t path_size)
{
    const time_t now = time(NULL);
    int n;

    if (mkdir("/data/ddd_drive", 0775) < 0 && errno != EEXIST)
        return -1;
    if (mkdir(LOG_DIR, 0775) < 0 && errno != EEXIST)
        return -1;

    n = snprintf(path, path_size, LOG_DIR "/%s_%lld_%ld.log",
                 LOG_PREFIX, (long long)now, (long)getpid());
    if (n < 0 || (size_t)n >= path_size) {
        errno = ENAMETOOLONG;
        return -1;
    }

    g_log = fopen(path, "a");
    if (g_log == NULL)
        return -1;
    (void)setvbuf(g_log, NULL, _IOLBF, 0);
    return 0;
}

static void close_log(void)
{
    if (g_log != NULL) {
        (void)fflush(g_log);
        (void)fclose(g_log);
        g_log = NULL;
    }
}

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
    return status < (uint32_t)(sizeof(names) / sizeof(names[0]))
        ? names[status] : "UNKNOWN";
}

static const char *cam_status_name(uint32_t status)
{
    switch (status & CAM_STATUS_MASK) {
    case CAM_REQ_INPROG: return "CAM_REQ_INPROG";
    case CAM_REQ_CMP: return "CAM_REQ_CMP";
    case CAM_REQ_ABORTED: return "CAM_REQ_ABORTED";
    case CAM_REQ_CMP_ERR: return "CAM_REQ_CMP_ERR";
    case CAM_BUSY: return "CAM_BUSY";
    case CAM_REQ_INVALID: return "CAM_REQ_INVALID";
    case CAM_PATH_INVALID: return "CAM_PATH_INVALID";
    case CAM_DEV_NOT_THERE: return "CAM_DEV_NOT_THERE";
    case CAM_UNREC_HBA_ERROR: return "CAM_UNREC_HBA_ERROR";
    case CAM_REQ_TOO_BIG: return "CAM_REQ_TOO_BIG";
    case CAM_SCSI_BUS_RESET: return "CAM_SCSI_BUS_RESET";
    case 0x2A: return "CAM_STATUS_0x2A_UNMAPPED";
    default: return "CAM_STATUS_OTHER";
    }
}

static const char *protocol_name(cam_proto protocol)
{
    switch (protocol) {
    case PROTO_UNKNOWN: return "PROTO_UNKNOWN";
    case PROTO_UNSPECIFIED: return "PROTO_UNSPECIFIED";
    case PROTO_SCSI: return "PROTO_SCSI";
    case PROTO_ATA: return "PROTO_ATA";
    case PROTO_ATAPI: return "PROTO_ATAPI";
    case PROTO_SATAPM: return "PROTO_SATAPM";
    case PROTO_SEMB: return "PROTO_SEMB";
    case PROTO_NVME: return "PROTO_NVME";
    default: return "PROTO_OTHER";
    }
}

static const char *transport_name(cam_xport transport)
{
    switch (transport) {
    case XPORT_UNKNOWN: return "XPORT_UNKNOWN";
    case XPORT_UNSPECIFIED: return "XPORT_UNSPECIFIED";
    case XPORT_ATA: return "XPORT_ATA";
    case XPORT_SATA: return "XPORT_SATA";
    case XPORT_USB: return "XPORT_USB";
    case XPORT_SAS: return "XPORT_SAS";
    case XPORT_SPI: return "XPORT_SPI";
    case XPORT_FC: return "XPORT_FC";
    case XPORT_NVME: return "XPORT_NVME";
    default: return "XPORT_OTHER";
    }
}

static void log_node_stat(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0) {
        log_event("[NODE] %s present mode=0%o rdev=0x%llx size=%lld",
                  path, (unsigned)st.st_mode,
                  (unsigned long long)st.st_rdev, (long long)st.st_size);
    } else {
        const int saved = errno;
        log_event("[NODE] %s unavailable errno=%d (%s)",
                  path, saved, strerror(saved));
    }
}

static int query_pairing_status(uint32_t *status_out, uint32_t *driver_out)
{
    struct {
        uint32_t reserved0;
        int32_t input_size;
        void *input_buffer;
        int32_t output_size;
        uint32_t align_pad;
        void *output_buffer;
        uint32_t driver_result;
        uint32_t reserved_tail;
    } arg;
    int fd, rc, saved;

    _Static_assert(sizeof(arg) == 0x28, "DDD ioctl envelope must be 0x28");

    memset(&arg, 0, sizeof(arg));
    *status_out = UINT32_MAX;
    fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) {
        saved = errno;
        log_event("[DDD] open /dev/ddd failed errno=%d (%s)", saved, strerror(saved));
        *driver_out = UINT32_MAX;
        return -1;
    }

    arg.output_size = (int32_t)sizeof(*status_out);
    arg.output_buffer = status_out;
    errno = 0;
    rc = ioctl(fd, DDD_GET_PAIRING_STATUS, &arg);
    saved = rc < 0 ? errno : 0;
    *driver_out = arg.driver_result;

    log_event("[DDD] GET_PAIRING_STATUS rc=%d errno=%d (%s) driver_result=0x%08x status=%u(%s)",
              rc, saved, saved ? strerror(saved) : "none",
              arg.driver_result, *status_out, pairing_status_name(*status_out));
    if (close(fd) < 0)
        log_event("[DDD] close /dev/ddd failed errno=%d (%s)", errno, strerror(errno));
    return rc;
}

static int submit_cam(int fd, union ccb *ccb, const char *label)
{
    int rc, saved;
    const uint32_t before_func = ccb->ccb_h.func_code;
    const uint32_t before_flags = ccb->ccb_h.flags;
    const path_id_t before_path = ccb->ccb_h.path_id;
    const target_id_t before_target = ccb->ccb_h.target_id;
    const lun_id_t before_lun = ccb->ccb_h.target_lun;

    log_event("[%s] submit func=0x%x flags=0x%08x path=%u target=%u lun=%llu",
              label, before_func, before_flags, (unsigned)before_path,
              (unsigned)before_target, (unsigned long long)before_lun);

    errno = 0;
    rc = ioctl(fd, CAMIOCOMMAND, ccb);
    saved = rc < 0 ? errno : 0;

    log_event("[%s] ioctl rc=%d errno=%d (%s) CAM_status=0x%08x(%s)",
              label, rc, saved, saved ? strerror(saved) : "none",
              ccb->ccb_h.status, cam_status_name(ccb->ccb_h.status));
    log_event("[%s] completion func=0x%x flags=0x%08x path=%u target=%u lun=%llu",
              label, ccb->ccb_h.func_code, ccb->ccb_h.flags,
              (unsigned)ccb->ccb_h.path_id, (unsigned)ccb->ccb_h.target_id,
              (unsigned long long)ccb->ccb_h.target_lun);

    return rc;
}

static void set_path(union ccb *ccb, const union ccb *path_inq)
{
    ccb->ccb_h.path_id = path_inq->ccb_h.path_id;
    ccb->ccb_h.target_id = path_inq->ccb_h.target_id;
    ccb->ccb_h.target_lun = path_inq->ccb_h.target_lun;
}

static int discover_pass_device(int *xpt_fd_out, int *pass_fd_out,
                                char *pass_path, size_t pass_path_size)
{
    union ccb ccb;
    int xpt_fd = -1, pass_fd = -1;
    int rc;
    char name[DEV_IDLEN + 1];

    *xpt_fd_out = -1;
    *pass_fd_out = -1;
    xpt_fd = open("/dev/xpt0", O_RDWR);
    if (xpt_fd < 0) {
        log_event("[CAM] open /dev/xpt0 failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    log_event("[CAM] open /dev/xpt0 PASS fd=%d", xpt_fd);

    memset(&ccb, 0, sizeof(ccb));
    ccb.cgdl.ccb_h.func_code = XPT_GDEVLIST;
    memcpy(ccb.cgdl.periph_name, "cd", 3);
    ccb.cgdl.unit_number = 0;

    errno = 0;
    rc = ioctl(xpt_fd, CAMGETPASSTHRU, &ccb);
    if (rc < 0) {
        log_event("[CAMGETPASSTHRU] ioctl failed errno=%d (%s)", errno, strerror(errno));
        goto fail;
    }

    memset(name, 0, sizeof(name));
    memcpy(name, ccb.cgdl.periph_name, DEV_IDLEN);
    log_event("[CAMGETPASSTHRU] rc=%d ccb_status=0x%08x(%s) list_status=%u pass_name='%s' unit=%u",
              rc, ccb.cgdl.ccb_h.status, cam_status_name(ccb.cgdl.ccb_h.status),
              (unsigned)ccb.cgdl.status, name, ccb.cgdl.unit_number);

    if ((ccb.cgdl.ccb_h.status & CAM_STATUS_MASK) != CAM_REQ_CMP ||
        ccb.cgdl.status == CAM_GDEVLIST_ERROR || name[0] == '\0') {
        log_event("[CAMGETPASSTHRU] response rejected; no pass node opened");
        goto fail;
    }

    if (snprintf(pass_path, pass_path_size, "/dev/%s%u",
                 name, ccb.cgdl.unit_number) < 0) {
        log_event("[CAM] pass path formatting failed");
        goto fail;
    }

    log_node_stat(pass_path);
    pass_fd = open(pass_path, O_RDWR);
    if (pass_fd < 0) {
        log_event("[CAM] open %s failed errno=%d (%s)", pass_path, errno, strerror(errno));
        goto fail;
    }

    log_event("[CAM] open %s PASS fd=%d", pass_path, pass_fd);
    *xpt_fd_out = xpt_fd;
    *pass_fd_out = pass_fd;
    return 0;

fail:
    if (pass_fd >= 0)
        (void)close(pass_fd);
    if (xpt_fd >= 0)
        (void)close(xpt_fd);
    return -1;
}

static int run_path_inquiry(int pass_fd, union ccb *path_ccb)
{
    memset(path_ccb, 0, sizeof(*path_ccb));
    path_ccb->cpi.ccb_h.func_code = XPT_PATH_INQ;

    if (submit_cam(pass_fd, path_ccb, "PATH_INQUIRY") < 0)
        return -1;
    if ((path_ccb->ccb_h.status & CAM_STATUS_MASK) != CAM_REQ_CMP)
        return -1;

    log_event("[PATH_INQ] version=%u protocol=%u(%s) protocol_version=%u transport=%u(%s) transport_version=%u maxio=%u",
              path_ccb->cpi.version_num,
              (unsigned)path_ccb->cpi.protocol, protocol_name(path_ccb->cpi.protocol),
              path_ccb->cpi.protocol_version,
              (unsigned)path_ccb->cpi.transport, transport_name(path_ccb->cpi.transport),
              path_ccb->cpi.transport_version, path_ccb->cpi.maxio);
    log_event("[PATH_INQ] sim='%.*s' hba='%.*s' dev='%.*s' unit=%u bus=%u hpath=%u initiator=%u",
              SIM_IDLEN, path_ccb->cpi.sim_vid,
              HBA_IDLEN, path_ccb->cpi.hba_vid,
              DEV_IDLEN, path_ccb->cpi.dev_name,
              path_ccb->cpi.unit_number, path_ccb->cpi.bus_id,
              (unsigned)path_ccb->cpi.hpath_id,
              (unsigned)path_ccb->cpi.initiator_id);
    log_event("[PATH_INQ] route path_id=%u target_id=%u lun=%llu",
              (unsigned)path_ccb->ccb_h.path_id,
              (unsigned)path_ccb->ccb_h.target_id,
              (unsigned long long)path_ccb->ccb_h.target_lun);
    return 0;
}

static int run_get_device_type(int pass_fd, const union ccb *path_ccb,
                                cam_proto *device_protocol_out)
{
    union ccb ccb;
    char vendor[9], product[17], revision[5];

    memset(&ccb, 0, sizeof(ccb));
    ccb.cgd.ccb_h.func_code = XPT_GDEV_TYPE;
    set_path(&ccb, path_ccb);

    if (submit_cam(pass_fd, &ccb, "GET_DEVICE_TYPE") < 0)
        return -1;
    if ((ccb.ccb_h.status & CAM_STATUS_MASK) != CAM_REQ_CMP)
        return -1;

    memcpy(vendor, ccb.cgd.inq_data.vendor, 8);
    memcpy(product, ccb.cgd.inq_data.product, 16);
    memcpy(revision, ccb.cgd.inq_data.revision, 4);
    vendor[8] = '\0';
    product[16] = '\0';
    revision[4] = '\0';

    *device_protocol_out = ccb.cgd.protocol;
    log_event("[GDEV_TYPE] protocol=%u(%s) peripheral_type=0x%02x removable=%u vendor='%.*s' product='%.*s' revision='%.*s'",
              (unsigned)ccb.cgd.protocol, protocol_name(ccb.cgd.protocol),
              SID_TYPE(&ccb.cgd.inq_data),
              SID_IS_REMOVABLE(&ccb.cgd.inq_data),
              8, vendor, 16, product, 4, revision);
    return 0;
}

static void ata_string(char *out, size_t out_size,
                       const uint8_t *identify, size_t offset, size_t length)
{
    size_t i, n = length;
    if (out_size == 0)
        return;
    if (n >= out_size)
        n = out_size - 1U;
    for (i = 0; i < n; ++i)
        out[i] = (char)identify[offset + (i ^ 1U)];
    while (n > 0 && (out[n - 1U] == ' ' || out[n - 1U] == '\0'))
        --n;
    out[n] = '\0';
}

static int guard_ok(const uint8_t *buffer, size_t data_size, uint8_t pattern)
{
    size_t i;
    for (i = 0; i < DATA_GUARD_SIZE; ++i)
        if (buffer[data_size + i] != pattern)
            return 0;
    return 1;
}

static uint32_t fnv1a32(const uint8_t *data, size_t length)
{
    uint32_t hash = 2166136261U;
    size_t i;
    for (i = 0; i < length; ++i) {
        hash ^= data[i];
        hash *= 16777619U;
    }
    return hash;
}

static int run_ata_identify(int pass_fd, const union ccb *path_ccb)
{
    union ccb ccb;
    uint8_t *allocation = NULL;
    uint8_t *data;
    char model[41], firmware[9];
    unsigned int sum = 0;
    size_t i;
    int alloc_rc, submit_rc, ok;

    alloc_rc = posix_memalign((void **)&allocation, 32U,
                              ATA_IDENT_SIZE + DATA_GUARD_SIZE);
    if (alloc_rc != 0) {
        log_event("[ATA_IDENTIFY] aligned allocation failed rc=%d", alloc_rc);
        return -1;
    }

    data = allocation;
    memset(data, 0, ATA_IDENT_SIZE);
    memset(data + ATA_IDENT_SIZE, 0xA7, DATA_GUARD_SIZE);

    memset(&ccb, 0, sizeof(ccb));
    cam_fill_ataio(&ccb.ataio, 0, NULL,
                   CAM_DIR_IN | CAM_DEV_QFRZDIS,
                   CAM_TAG_ACTION_NONE, data, ATA_IDENT_SIZE, 10000U);
    set_path(&ccb, path_ccb);
    ccb.ataio.cmd.flags = CAM_ATAIO_NEEDRESULT;
    ccb.ataio.cmd.command = ATA_ATAPI_IDENTIFY;

    log_event("[ATA_IDENTIFY] read-only ATA IDENTIFY PACKET DEVICE (0x%02x) data_len=%u aligned32=%u",
              ATA_ATAPI_IDENTIFY, ATA_IDENT_SIZE,
              ((uintptr_t)data & 31U) == 0U);
    submit_rc = submit_cam(pass_fd, &ccb, "ATA_IDENTIFY");
    ok = submit_rc >= 0 &&
         (ccb.ccb_h.status & CAM_STATUS_MASK) == CAM_REQ_CMP;

    log_event("[ATA_IDENTIFY] ata_status=0x%02x ata_error=0x%02x resid=%u result_flags=0x%02x",
              ccb.ataio.res.status, ccb.ataio.res.error,
              ccb.ataio.resid, ccb.ataio.res.flags);

    if (ok) {
        ata_string(model, sizeof(model), data, 54U, 40U);
        ata_string(firmware, sizeof(firmware), data, 46U, 8U);
        for (i = 0; i < ATA_IDENT_SIZE; ++i)
            sum = (sum + data[i]) & 0xFFU;
        log_event("[ATA_IDENTIFY] response_valid model='%s' firmware='%s' word0=0x%04x checksum_signature=0x%02x checksum_sum=0x%02x checksum_valid=%u data_hash=0x%08x",
                  model, firmware,
                  (unsigned)((uint16_t)data[0] | ((uint16_t)data[1] << 8)),
                  data[511], sum,
                  (data[511] == 0xA5U && sum == 0U),
                  fnv1a32(data, ATA_IDENT_SIZE));
    } else {
        log_event("[ATA_IDENTIFY] no valid IDENTIFY response; buffer_nonzero_hash=0x%08x",
                  fnv1a32(data, ATA_IDENT_SIZE));
    }

    log_event("[ATA_IDENTIFY] guard_ok=%u", guard_ok(allocation, ATA_IDENT_SIZE, 0xA7U));
    free(allocation);
    return ok ? 0 : -1;
}

typedef struct {
    int ioctl_rc;
    uint32_t cam_status;
    uint8_t scsi_status;
    int autosense_valid;
    int sense_valid;
    uint8_t sense_key;
    uint8_t asc;
    uint8_t ascq;
    int target_responded;
    int command_good;
    int no_medium;
} scsi_result_t;

static void log_sense(const char *label, const struct ccb_scsiio *csio)
{
    const uint8_t *sense = (const uint8_t *)&csio->sense_data;
    const uint8_t response = sense[0] & 0x7FU;

    if ((csio->ccb_h.status & CAM_AUTOSNS_VALID) != 0U &&
        (response == 0x70U || response == 0x71U ||
         response == 0x72U || response == 0x73U)) {
        if (response == 0x70U || response == 0x71U) {
            log_event("[%s] sense_valid=1 response=0x%02x key=0x%x asc=0x%02x ascq=0x%02x sense_len=%u",
                      label, response, sense[2] & 0x0FU, sense[12], sense[13],
                      csio->sense_len);
        } else {
            log_event("[%s] sense_valid=1 response=0x%02x key=0x%x asc=0x%02x ascq=0x%02x sense_len=%u",
                      label, response, sense[1] & 0x0FU, sense[2], sense[3],
                      csio->sense_len);
        }
    } else {
        log_event("[%s] autosense_valid=0 status_flags=0x%08x sense_len=%u sense_resid=%u",
                  label, csio->ccb_h.status, csio->sense_len, csio->sense_resid);
    }
}

static int decode_sense(const struct ccb_scsiio *csio, uint8_t *key,
                        uint8_t *asc, uint8_t *ascq)
{
    const uint8_t *sense = (const uint8_t *)&csio->sense_data;
    const uint8_t response = sense[0] & 0x7FU;

    if ((csio->ccb_h.status & CAM_AUTOSNS_VALID) == 0U)
        return 0;
    if (response == 0x70U || response == 0x71U) {
        *key = sense[2] & 0x0FU;
        *asc = sense[12];
        *ascq = sense[13];
        return 1;
    }
    if (response == 0x72U || response == 0x73U) {
        *key = sense[1] & 0x0FU;
        *asc = sense[2];
        *ascq = sense[3];
        return 1;
    }
    return 0;
}

static const char *scsi_classification(const scsi_result_t *result)
{
    if (result->command_good)
        return "COMMAND_OK";
    if (result->no_medium)
        return "NO_MEDIUM_TARGET_RESPONDED";
    if (result->target_responded)
        return "CHECK_CONDITION_TARGET_RESPONDED";
    if ((result->cam_status & CAM_STATUS_MASK) == 0x2AU)
        return "CAM_STATUS_0x2A_UNMAPPED";
    return "NO_VALID_TARGET_RESPONSE";
}

static scsi_result_t run_scsi(int pass_fd, const union ccb *path_ccb,
                              const char *label, const uint8_t *cdb,
                              uint8_t cdb_len, uint32_t data_len)
{
    union ccb ccb;
    uint8_t *allocation = NULL;
    uint8_t *data = NULL;
    uint32_t flags = CAM_DIR_NONE | CAM_DEV_QFRZDIS;
    int alloc_rc = 0;
    int submit_rc;
    scsi_result_t result;

    memset(&result, 0, sizeof(result));
    result.ioctl_rc = -1;
    result.cam_status = UINT32_MAX;
    result.scsi_status = 0xFFU;

    if (data_len != 0U) {
        alloc_rc = posix_memalign((void **)&allocation, 32U,
                                  (size_t)data_len + DATA_GUARD_SIZE);
        if (alloc_rc != 0) {
            log_event("[%s] aligned data allocation failed rc=%d", label, alloc_rc);
            return result;
        }
        data = allocation;
        memset(data, 0, data_len);
        memset(data + data_len, 0xB6, DATA_GUARD_SIZE);
        flags = CAM_DIR_IN | CAM_DEV_QFRZDIS;
    }

    memset(&ccb, 0, sizeof(ccb));
    cam_fill_csio(&ccb.csio, 0, NULL, flags, CAM_TAG_ACTION_NONE,
                  data, data_len, (uint8_t)sizeof(ccb.csio.sense_data),
                  cdb_len, 10000U);
    set_path(&ccb, path_ccb);
    memcpy(ccb.csio.cdb_io.cdb_bytes, cdb, cdb_len);

    log_event("[%s] read-only SCSI command cdb_len=%u data_len=%u cdb=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
              label, cdb_len, data_len,
              cdb[0], cdb_len > 1U ? cdb[1] : 0U,
              cdb_len > 2U ? cdb[2] : 0U,
              cdb_len > 3U ? cdb[3] : 0U,
              cdb_len > 4U ? cdb[4] : 0U,
              cdb_len > 5U ? cdb[5] : 0U,
              cdb_len > 6U ? cdb[6] : 0U,
              cdb_len > 7U ? cdb[7] : 0U,
              cdb_len > 8U ? cdb[8] : 0U,
              cdb_len > 9U ? cdb[9] : 0U);

    submit_rc = submit_cam(pass_fd, &ccb, label);
    result.ioctl_rc = submit_rc;
    result.cam_status = ccb.ccb_h.status;
    result.scsi_status = ccb.csio.scsi_status;
    result.autosense_valid = (ccb.ccb_h.status & CAM_AUTOSNS_VALID) != 0U;
    result.sense_valid = decode_sense(&ccb.csio, &result.sense_key,
                                      &result.asc, &result.ascq);
    result.command_good =
        (ccb.ccb_h.status & CAM_STATUS_MASK) == CAM_REQ_CMP &&
        ccb.csio.scsi_status == SCSI_STATUS_OK;
    result.target_responded = result.command_good ||
        ((ccb.ccb_h.status & CAM_STATUS_MASK) == CAM_SCSI_STATUS_ERROR &&
         ccb.csio.scsi_status == 0x02U && result.sense_valid);
    result.no_medium = result.sense_valid && result.sense_key == 0x02U &&
                       result.asc == 0x3AU;

    log_event("[%s] scsi_status=0x%02x resid=%u sense_resid=%u autosense_valid=%u",
              label, ccb.csio.scsi_status, ccb.csio.resid,
              ccb.csio.sense_resid, result.autosense_valid);
    log_sense(label, &ccb.csio);
    log_event("[%s] classification=%s target_responded=%u command_good=%u sense_valid=%u sense_key=0x%02x asc=0x%02x ascq=0x%02x no_medium=%u",
              label, scsi_classification(&result), result.target_responded,
              result.command_good, result.sense_valid, result.sense_key,
              result.asc, result.ascq, result.no_medium);

    if (data != NULL) {
        log_event("[%s] data_hash=0x%08x guard_ok=%u",
                  label, fnv1a32(data, data_len),
                  guard_ok(allocation, data_len, 0xB6U));

        if ((ccb.ccb_h.status & CAM_STATUS_MASK) == CAM_REQ_CMP &&
            ccb.csio.scsi_status == SCSI_STATUS_OK &&
            cdb[0] == INQUIRY) {
            char vendor[9], product[17], revision[5];
            memcpy(vendor, data + 8U, 8U);
            memcpy(product, data + 16U, 16U);
            memcpy(revision, data + 32U, 4U);
            vendor[8] = '\0';
            product[16] = '\0';
            revision[4] = '\0';
            log_event("[%s] inquiry_identity peripheral_type=0x%02x removable=%u vendor='%.*s' product='%.*s' revision='%.*s'",
                      label, data[0] & 0x1FU, (data[1] & 0x80U) != 0U,
                      8, vendor, 16, product, 4, revision);
        }

        if ((ccb.ccb_h.status & CAM_STATUS_MASK) == CAM_REQ_CMP &&
            ccb.csio.scsi_status == SCSI_STATUS_OK &&
            cdb[0] == 0x43U && data_len >= 4U) {
            log_event("[%s] READ_TOC response_length=%u first_track=%u last_track=%u",
                      label, ((unsigned)data[0] << 8) | data[1],
                      data[2], data[3]);
        }
        free(allocation);
    }

    return result;
}

static void run_cdio_probes(int *open_ok, int *capability_ok, int *toc_ok)
{
    struct ioc_capability capability;
    struct ioc_toc_header header;
    int fd, rc, saved;

    *open_ok = 0;
    *capability_ok = 0;
    *toc_ok = 0;

    fd = open("/dev/cd0", O_RDONLY);
    if (fd < 0) {
        saved = errno;
        log_event("[CDIO] open /dev/cd0 failed errno=%d (%s)", saved, strerror(saved));
        return;
    }
    *open_ok = 1;
    log_event("[CDIO] open /dev/cd0 PASS fd=%d", fd);

    memset(&capability, 0, sizeof(capability));
    errno = 0;
    rc = ioctl(fd, CDIOCCAPABILITY, &capability);
    saved = rc < 0 ? errno : 0;
    if (rc == 0) {
        *capability_ok = 1;
        log_event("[CDIO] CDIOCCAPABILITY PASS play=0x%llx routing=0x%llx special=0x%llx",
                  (unsigned long long)capability.play_function,
                  (unsigned long long)capability.routing_function,
                  (unsigned long long)capability.special_function);
    } else {
        log_event("[CDIO] CDIOCCAPABILITY failed rc=%d errno=%d (%s)",
                  rc, saved, saved ? strerror(saved) : "none");
    }

    memset(&header, 0, sizeof(header));
    errno = 0;
    rc = ioctl(fd, CDIOREADTOCHEADER, &header);
    saved = rc < 0 ? errno : 0;
    if (rc == 0) {
        *toc_ok = 1;
        log_event("[CDIO] CDIOREADTOCHEADER PASS length=%u first_track=%u last_track=%u",
                  (unsigned)header.len, (unsigned)header.starting_track,
                  (unsigned)header.ending_track);
    } else {
        log_event("[CDIO] CDIOREADTOCHEADER failed rc=%d errno=%d (%s)",
                  rc, saved, saved ? strerror(saved) : "none");
    }

    if (close(fd) < 0)
        log_event("[CDIO] close /dev/cd0 failed errno=%d (%s)", errno, strerror(errno));
}


/*
 * Observe media readiness for 30 seconds.
 * This routine does not load/eject media, start/stop the spindle, reset CAM,
 * alter pairing, or write device/persistent state. The user must handle the
 * physical disc; the ELF only polls standard read-only status/TOC commands.
 */
static int run_media_monitor(int pass_fd, const union ccb *path_ccb)
{
    static const uint8_t tur_cdb[6] = {0x00, 0, 0, 0, 0, 0};
    static const uint8_t toc_cdb[10] = {0x43, 0, 0, 0, 0, 0, 0, 0,
                                        TOC_SIZE, 0};
    unsigned int ready_count = 0;
    unsigned int no_medium_count = 0;
    unsigned int unknown_count = 0;
    unsigned int second;

    log_event("[MEDIA_MONITOR] begin duration_seconds=30 interval_seconds=1");
    log_event("[MEDIA_MONITOR] instruction=insert_only_if_the_slot_accepts_normally; never_force; no_tray_or_mechanism_command");

    for (second = 0; second < 30U; ++second) {
        scsi_result_t result = run_scsi(pass_fd, path_ccb,
                                        "MEDIA_MONITOR_TEST_UNIT_READY",
                                        tur_cdb, sizeof(tur_cdb), 0U);

        if (result.command_good) {
            ++ready_count;
            log_event("[MEDIA_MONITOR] elapsed_seconds=%u state=READY cam_status=0x%08x scsi_status=0x%02x",
                      second, result.cam_status, result.scsi_status);
            if (ready_count == 1U) {
                scsi_result_t toc_result = run_scsi(pass_fd, path_ccb,
                                                    "MEDIA_MONITOR_READ_TOC",
                                                    toc_cdb, sizeof(toc_cdb),
                                                    TOC_SIZE);
                log_event("[MEDIA_MONITOR] first_ready_toc=%s",
                          scsi_classification(&toc_result));
            }
        } else if (result.no_medium) {
            ++no_medium_count;
            log_event("[MEDIA_MONITOR] elapsed_seconds=%u state=NO_MEDIUM sense_key=0x%02x asc=0x%02x ascq=0x%02x",
                      second, result.sense_key, result.asc, result.ascq);
        } else {
            ++unknown_count;
            log_event("[MEDIA_MONITOR] elapsed_seconds=%u state=UNCONFIRMED classification=%s cam_status=0x%08x scsi_status=0x%02x sense_valid=%u",
                      second, scsi_classification(&result), result.cam_status,
                      result.scsi_status, result.sense_valid);
        }

        if (second + 1U < 30U) {
            struct timespec delay;
            delay.tv_sec = 1;
            delay.tv_nsec = 0;
            while (nanosleep(&delay, &delay) < 0 && errno == EINTR) {
                /* Resume the remaining one-second interval. */
            }
        }
    }

    log_event("[MEDIA_MONITOR] complete ready_observations=%u no_medium_observations=%u unconfirmed_observations=%u",
              ready_count, no_medium_count, unknown_count);
    return ready_count > 0U ? 0 : -1;
}


/*
 * CAM metadata probes only. XPT_PATH_STATS reports the last path reset
 * timestamp; XPT_GDEV_STATS reports queue/opening counters; the current
 * transfer-settings CCB reports the active protocol/transport parameters.
 * No setter, reset, scan, abort, or rescan function is submitted here.
 */
static int run_path_stats(int pass_fd, const union ccb *path_ccb)
{
    union ccb ccb;
    int rc;

    memset(&ccb, 0, sizeof(ccb));
    ccb.cpis.ccb_h.func_code = XPT_PATH_STATS;
    set_path(&ccb, path_ccb);

    rc = submit_cam(pass_fd, &ccb, "CAM_PATH_STATS");
    if (rc < 0 || (ccb.ccb_h.status & CAM_STATUS_MASK) != CAM_REQ_CMP) {
        log_event("[CAM_PATH_STATS] unavailable ioctl_rc=%d status=0x%08x",
                  rc, ccb.ccb_h.status);
        return -1;
    }

    log_event("[CAM_PATH_STATS] last_reset_sec=%lld last_reset_usec=%lld",
              (long long)ccb.cpis.last_reset.tv_sec,
              (long long)ccb.cpis.last_reset.tv_usec);
    return 0;
}

static int run_device_stats(int pass_fd, const union ccb *path_ccb)
{
    union ccb ccb;
    int rc;

    memset(&ccb, 0, sizeof(ccb));
    ccb.cgds.ccb_h.func_code = XPT_GDEV_STATS;
    set_path(&ccb, path_ccb);

    rc = submit_cam(pass_fd, &ccb, "CAM_DEVICE_STATS");
    if (rc < 0 || (ccb.ccb_h.status & CAM_STATUS_MASK) != CAM_REQ_CMP) {
        log_event("[CAM_DEVICE_STATS] unavailable ioctl_rc=%d status=0x%08x",
                  rc, ccb.ccb_h.status);
        return -1;
    }

    log_event("[CAM_DEVICE_STATS] openings=%d active=%d allocated=%d queued=%d held=%d maxtags=%d mintags=%d last_reset_sec=%lld last_reset_usec=%lld",
              ccb.cgds.dev_openings, ccb.cgds.dev_active,
              ccb.cgds.allocated, ccb.cgds.queued, ccb.cgds.held,
              ccb.cgds.maxtags, ccb.cgds.mintags,
              (long long)ccb.cgds.last_reset.tv_sec,
              (long long)ccb.cgds.last_reset.tv_usec);
    return 0;
}

static int run_current_transport_settings(int pass_fd,
                                          const union ccb *path_ccb)
{
    union ccb ccb;
    int rc;

    memset(&ccb, 0, sizeof(ccb));
    ccb.cts.ccb_h.func_code = XPT_GET_TRAN_SETTINGS;
    ccb.cts.type = CTS_TYPE_CURRENT_SETTINGS;
    set_path(&ccb, path_ccb);

    rc = submit_cam(pass_fd, &ccb, "CAM_GET_TRAN_SETTINGS");
    if (rc < 0 || (ccb.ccb_h.status & CAM_STATUS_MASK) != CAM_REQ_CMP) {
        log_event("[CAM_GET_TRAN_SETTINGS] unavailable ioctl_rc=%d status=0x%08x",
                  rc, ccb.ccb_h.status);
        return -1;
    }

    log_event("[CAM_GET_TRAN_SETTINGS] protocol=%u(%s) protocol_version=%u transport=%u(%s) transport_version=%u proto_valid=0x%x xport_valid=0x%x",
              (unsigned)ccb.cts.protocol, protocol_name(ccb.cts.protocol),
              ccb.cts.protocol_version,
              (unsigned)ccb.cts.transport, transport_name(ccb.cts.transport),
              ccb.cts.transport_version,
              ccb.cts.proto_specific.valid, ccb.cts.xport_specific.valid);

    if (ccb.cts.protocol == PROTO_SCSI) {
        log_event("[CAM_GET_TRAN_SETTINGS] scsi_valid=0x%x scsi_flags=0x%x tag_queue_enabled=%u",
                  ccb.cts.proto_specific.scsi.valid,
                  ccb.cts.proto_specific.scsi.flags,
                  (ccb.cts.proto_specific.scsi.valid & CTS_SCSI_VALID_TQ) != 0U &&
                  (ccb.cts.proto_specific.scsi.flags & CTS_SCSI_FLAGS_TAG_ENB) != 0U);
    }

    if (ccb.cts.transport == XPORT_SATA) {
        const struct ccb_trans_settings_sata *sata =
            &ccb.cts.xport_specific.sata;
        log_event("[CAM_GET_TRAN_SETTINGS] sata_valid=0x%x mode=%d bytecount=%u revision=%d pm_present=%u tags=%u atapi_cdb_len=%u caps=0x%08x",
                  sata->valid, sata->mode, sata->bytecount, sata->revision,
                  sata->pm_present, sata->tags, sata->atapi, sata->caps);
    }

    return 0;
}

static unsigned int run_cam_metadata_snapshot(int pass_fd,
                                               const union ccb *path_ccb,
                                               const char *snapshot)
{
    int path_rc, device_rc, transport_rc;
    unsigned int mask = 0U;

    log_event("[CAM_METADATA] snapshot=%s begin", snapshot);
    path_rc = run_path_stats(pass_fd, path_ccb);
    device_rc = run_device_stats(pass_fd, path_ccb);
    transport_rc = run_current_transport_settings(pass_fd, path_ccb);

    if (path_rc == 0)
        mask |= 0x01U;
    if (device_rc == 0)
        mask |= 0x02U;
    if (transport_rc == 0)
        mask |= 0x04U;

    log_event("[CAM_METADATA] snapshot=%s path_stats=%s device_stats=%s current_transport=%s success_mask=0x%x",
              snapshot,
              path_rc == 0 ? "PASS" : "UNAVAILABLE",
              device_rc == 0 ? "PASS" : "UNAVAILABLE",
              transport_rc == 0 ? "PASS" : "UNAVAILABLE",
              mask);
    return mask;
}

int main(void)
{
    char log_path[256] = {0};
    char notification[512];
    char pass_path[64] = {0};
    uint32_t pairing_before = UINT32_MAX, pairing_after = UINT32_MAX;
    uint32_t driver_result = UINT32_MAX;
    uint64_t firmware = (uint64_t)kernel_get_fw_version();
    time_t started = time(NULL);
    int log_rc, xpt_fd = -1, pass_fd = -1;
    int ddd_before_rc, ddd_after_rc;
    int cam_rc = -1, ata_rc = -1, gdev_rc = -1;
    int media_monitor_rc = -1;
    unsigned int cam_metadata_before = 0U, cam_metadata_after = 0U;
    int cdio_open_ok = 0, cdio_capability_ok = 0, cdio_toc_ok = 0;
    cam_proto device_protocol = PROTO_UNKNOWN;
    union ccb path_ccb;
    scsi_result_t tur_result, inquiry_result, toc_result;
    const uint8_t tur_cdb[6] = {0x00, 0, 0, 0, 0, 0};
    const uint8_t inquiry_cdb[6] = {INQUIRY, 0, 0, 0, INQUIRY_SIZE, 0};
    const uint8_t toc_cdb[10] = {0x43, 0, 0, 0, 0, 0, 0, 0,
                                 TOC_SIZE, 0};

    log_rc = open_log(log_path, sizeof(log_path));
    if (log_rc != 0) {
        const int saved = errno;
        (void)snprintf(log_path, sizeof(log_path), "LOG_OPEN_FAILED errno=%d (%s)",
                       saved, strerror(saved));
    }

    diag_printf("============================================================\n");
    log_event("DDD Reader v1.2.4-rc.1 — READ-ONLY CAM TRANSPORT DIAGNOSTICS");
    log_event("timestamp_unix=%lld pid=%ld firmware_code=0x%llx",
              (long long)started, (long)getpid(), (unsigned long long)firmware);
    log_event("scope=READ_ONLY; no DDD registration/deletion; no nonce/certificate collection; no kernel or ShellCore patch");
    log_event("Commands: read-only CAM path/device statistics, current transport settings, protocol-aware SCSI monitoring, and CDIO capability/TOC queries; no mechanism-control commands");
    log_event("log_path=%s log_open=%s", log_path, log_rc == 0 ? "PASS" : "FAIL");
    log_event("ABI: sizeof(union ccb)=0x%zx CAM_VERSION=0x%x",
              sizeof(union ccb), CAM_VERSION);

    (void)snprintf(notification, sizeof(notification),
                   "DDD Reader v1.2.4-rc.1 started. Read-only drive diagnostics. Log: %s",
                   log_path);
    notify_user(notification);

    log_node_stat("/dev/ddd");
    log_node_stat("/dev/xpt0");
    log_node_stat("/dev/cd0");
    log_node_stat("/dev/pass0");

    run_cdio_probes(&cdio_open_ok, &cdio_capability_ok, &cdio_toc_ok);

    ddd_before_rc = query_pairing_status(&pairing_before, &driver_result);
    log_event("[DDD] status_before_rc=%d pairing_before=%u(%s)",
              ddd_before_rc, pairing_before, pairing_status_name(pairing_before));

    if (discover_pass_device(&xpt_fd, &pass_fd, pass_path, sizeof(pass_path)) == 0) {
        cam_rc = 0;
        if (run_path_inquiry(pass_fd, &path_ccb) == 0) {
            gdev_rc = run_get_device_type(pass_fd, &path_ccb, &device_protocol);
            if (gdev_rc == 0)
                cam_metadata_before = run_cam_metadata_snapshot(pass_fd, &path_ccb, "BEFORE_COMMANDS");

            if (gdev_rc == 0 && device_protocol == PROTO_ATA) {
                log_event("[PROTOCOL] device_protocol=PROTO_ATA; controller_path_protocol=%s transport=%s",
                          protocol_name(path_ccb.cpi.protocol),
                          transport_name(path_ccb.cpi.transport));
                ata_rc = run_ata_identify(pass_fd, &path_ccb);
                log_event("[SCSI] skipped: target device protocol is ATA, not SCSI/ATAPI");
            } else if (gdev_rc == 0 &&
                       (device_protocol == PROTO_SCSI || device_protocol == PROTO_ATAPI)) {
                log_event("[PROTOCOL] device_protocol=%s; controller_path_protocol=%s transport=%s; using SCSI CDBs, not ATA IDENTIFY",
                          protocol_name(device_protocol),
                          protocol_name(path_ccb.cpi.protocol),
                          transport_name(path_ccb.cpi.transport));
                log_event("[ATA_IDENTIFY] skipped: Get Device Type reports a SCSI/ATAPI target; controller transport alone does not select ATA commands");
                tur_result = run_scsi(pass_fd, &path_ccb, "SCSI_TEST_UNIT_READY",
                                      tur_cdb, sizeof(tur_cdb), 0U);
                inquiry_result = run_scsi(pass_fd, &path_ccb, "SCSI_INQUIRY",
                                          inquiry_cdb, sizeof(inquiry_cdb), INQUIRY_SIZE);
                toc_result = run_scsi(pass_fd, &path_ccb, "SCSI_READ_TOC",
                                      toc_cdb, sizeof(toc_cdb), TOC_SIZE);
                media_monitor_rc = run_media_monitor(pass_fd, &path_ccb);
            } else {
                log_event("[PROTOCOL] device protocol unavailable/unsupported; ATA/SCSI commands skipped");
                log_event("[ATA_IDENTIFY] skipped: target protocol was not confirmed as ATA");
                log_event("[SCSI] skipped: target protocol was not confirmed as SCSI/ATAPI");
            }
            if (gdev_rc == 0)
                cam_metadata_after = run_cam_metadata_snapshot(pass_fd, &path_ccb, "AFTER_COMMANDS");
        } else {
            log_event("[CAM] stopped: Path Inquiry did not complete");
        }
    } else {
        log_event("[CAM] discovery failed; no ATA/SCSI commands submitted");
    }

    ddd_after_rc = query_pairing_status(&pairing_after, &driver_result);
    log_event("[DDD] status_after_rc=%d pairing_after=%u(%s)",
              ddd_after_rc, pairing_after, pairing_status_name(pairing_after));

    log_event("[SUMMARY] cam_discovery=%s get_device_type=%s device_protocol=%s ata_identify=%s scsi_tur=%s scsi_inquiry=%s scsi_read_toc=%s media_monitor=%s cam_metadata_before=0x%x cam_metadata_after=0x%x cdio_open=%s cdio_capability=%s cdio_toc_header=%s pairing_before=%s pairing_after=%s",
              cam_rc == 0 ? "PASS" : "FAIL",
              gdev_rc == 0 ? "PASS" : "FAIL",
              protocol_name(device_protocol),
              (gdev_rc == 0 && (device_protocol == PROTO_SCSI || device_protocol == PROTO_ATAPI)) ? "SKIPPED_TARGET_PROTO_SCSI" : (ata_rc == 0 ? "PASS" : (gdev_rc == 0 && device_protocol == PROTO_ATA ? "FAIL_OR_UNAVAILABLE" : "SKIPPED_UNSUPPORTED_OR_UNKNOWN_PROTOCOL")),
              gdev_rc == 0 && (device_protocol == PROTO_SCSI || device_protocol == PROTO_ATAPI) ? scsi_classification(&tur_result) : "SKIPPED",
              gdev_rc == 0 && (device_protocol == PROTO_SCSI || device_protocol == PROTO_ATAPI) ? scsi_classification(&inquiry_result) : "SKIPPED",
              gdev_rc == 0 && (device_protocol == PROTO_SCSI || device_protocol == PROTO_ATAPI) ? scsi_classification(&toc_result) : "SKIPPED",
              media_monitor_rc == 0 ? "READY_OBSERVED" : (gdev_rc == 0 && (device_protocol == PROTO_SCSI || device_protocol == PROTO_ATAPI) ? "NO_READY_OBSERVED" : "SKIPPED"),
              cam_metadata_before, cam_metadata_after,
              cdio_open_ok ? "PASS" : "FAIL",
              cdio_capability_ok ? "PASS" : (cdio_open_ok ? "UNAVAILABLE" : "NOT_RUN"),
              cdio_toc_ok ? "PASS" : (cdio_open_ok ? "NO_RESPONSE_OR_NO_MEDIA" : "NOT_RUN"),
              pairing_status_name(pairing_before),
              pairing_status_name(pairing_after));
    log_event("[RESULT] diagnostic_complete=1 persistent_state_modified=NO");
    log_event("[RESULT] CAM_METADATA_MASK bits: 0x1=PATH_STATS, 0x2=DEVICE_STATS, 0x4=GET_TRAN_SETTINGS");
    log_event("[RESULT] interpretation=ATA_IDENTIFY_tests_device_response; SCSI_TUR_and_READ_TOC_test_media_path; neither proves genuine pairing or AACS authorization");
    log_event("log_complete=1");

    if (pass_fd >= 0 && close(pass_fd) < 0)
        log_event("[CAM] close %s failed errno=%d (%s)", pass_path, errno, strerror(errno));
    if (xpt_fd >= 0 && close(xpt_fd) < 0)
        log_event("[CAM] close /dev/xpt0 failed errno=%d (%s)", errno, strerror(errno));

    (void)snprintf(notification, sizeof(notification),
                   "DDD v1.2.4-rc.1 complete. Media monitor=%s CAM metadata=0x%x. Log: %s",
                   media_monitor_rc == 0 ? "READY" : "NO_READY",
                   cam_metadata_after,
                   log_path);
    notify_user(notification);

    diag_printf("============================================================\n");
    close_log();
    return 0;
}
