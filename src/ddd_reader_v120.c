#define _POSIX_C_SOURCE 200112L

/*
 * DDD Reader v1.2.0-rc.1 — robust, read-only CAM/DDD diagnostics.
 *
 * This build is a diagnostic candidate, not a pairing/activation tool.
 * It queries the real DDD nonce/status, inspects CAM Path Inquiry and
 * Get Device Type, then compares SCSI TEST UNIT READY and INQUIRY with
 * CAM_PASS_ERR_RECOVER disabled/enabled.
 *
 * It does NOT submit DDD registration/deletion IOCTLs, send drive-specific
 * certificate commands, expose nonce/certificate bytes, modify pairing state,
 * or update firmware.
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
#include <unistd.h>

#include <ps5/kernel.h>

#define DDD_GET_NONCE          0xC0284401UL
#define DDD_GET_PAIRING_STATUS 0xC0284406UL
#define CAMIOCOMMAND           0xC4E01902UL
#define CAMGETPASSTHRU         0xC4E01903UL

#define CAM_FRAME_SIZE         0x4E0U
#define CAM_GUARD_SIZE         32U
#define CAM_DATA_SIZE          96U
#define CAM_SENSE_SIZE         252U

#define XPT_GDEVLIST           0x003U
#define XPT_GDEV_TYPE          0x002U
#define XPT_PATH_INQ           0x004U
#define XPT_SCSI_IO            0x901U

#define CAM_REQ_CMP            0x01U
#define CAM_STATUS_MASK        0x3FU
#define CAM_AUTOSNS_VALID      0x80U

#define CAM_DIR_IN             0x00000040U
#define CAM_DIR_NONE           0x000000C0U
#define CAM_DEV_QFRZDIS        0x00000400U
#define CAM_PASS_ERR_RECOVER   0x00010000U
#define CAM_DIS_AUTODISC       0x02000000U

#define CAM_PROTO_OFFSET       0x130U
#define CAM_TRANSPORT_OFFSET   0x138U
#define CAM_DEV_NAME_OFFSET    0x114U
#define CAM_UNIT_OFFSET        0x124U
#define CAM_BUS_ID_OFFSET      0x128U
#define CAM_HPATH_ID_OFFSET    0x0ECU
#define CAM_INITIATOR_OFFSET   0x0F0U
#define CAM_MAXIO_OFFSET       0x1C0U

typedef struct {
    uint32_t reserved0;       /* +0x00 */
    int32_t input_size;       /* +0x04 */
    void *input_buffer;       /* +0x08 */
    int32_t output_size;      /* +0x10 */
    uint32_t align_pad;       /* +0x14 */
    void *output_buffer;      /* +0x18 */
    uint32_t driver_result;   /* +0x20 */
    uint32_t reserved_tail;   /* +0x24 */
} ddd_ioctl_arg_t;

_Static_assert(sizeof(void *) == 8, "PS5 payload must be 64-bit");
_Static_assert(sizeof(ddd_ioctl_arg_t) == 0x28, "DDD ioctl envelope must be 0x28 bytes");
_Static_assert(CAM_FRAME_SIZE == 0x4E0U, "CAM v0x19 CCB size mismatch");

typedef struct {
    uint8_t *allocation;
    uint8_t *frame;
} guarded_frame_t;

static FILE *g_log_file;
static uint32_t g_sequence;

typedef struct {
    int rc;
    int error_number;
} ioctl_result_t;

static void diag_printf(const char *fmt, ...)
{
    va_list ap, log_ap;
    va_start(ap, fmt);
    va_copy(log_ap, ap);
    (void)vprintf(fmt, ap);
    if (g_log_file != NULL) {
        (void)vfprintf(g_log_file, fmt, log_ap);
        (void)fflush(g_log_file);
    }
    va_end(log_ap);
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

static int log_open(char *path, size_t path_size)
{
    time_t now = time(NULL);
    int n;

    if (mkdir("/data/ddd_drive", 0775) < 0 && errno != EEXIST)
        return -1;
    if (mkdir("/data/ddd_drive/logs", 0775) < 0 && errno != EEXIST)
        return -1;

    n = snprintf(path, path_size,
                 "/data/ddd_drive/logs/ddd_reader_v1.2.0-rc1_%lld_%ld.log",
                 (long long)now, (long)getpid());
    if (n < 0 || (size_t)n >= path_size) {
        errno = ENAMETOOLONG;
        return -1;
    }

    g_log_file = fopen(path, "a");
    if (g_log_file == NULL)
        return -1;
    (void)setvbuf(g_log_file, NULL, _IOLBF, 0);
    return 0;
}

static void log_close(void)
{
    if (g_log_file != NULL) {
        (void)fflush(g_log_file);
        (void)fclose(g_log_file);
        g_log_file = NULL;
    }
}

static uint32_t read_u32(const uint8_t *p, size_t offset)
{
    uint32_t value;
    memcpy(&value, p + offset, sizeof(value));
    return value;
}

static uint64_t read_u64(const uint8_t *p, size_t offset)
{
    uint64_t value;
    memcpy(&value, p + offset, sizeof(value));
    return value;
}

static void write_u8(uint8_t *p, size_t offset, uint8_t value)
{
    p[offset] = value;
}

static void write_u32(uint8_t *p, size_t offset, uint32_t value)
{
    memcpy(p + offset, &value, sizeof(value));
}

static void write_u64(uint8_t *p, size_t offset, uint64_t value)
{
    memcpy(p + offset, &value, sizeof(value));
}

static uint64_t swap_u32_halves(uint64_t value)
{
    return (value << 32) | (value >> 32);
}

static uint32_t fnv1a32(const uint8_t *p, size_t n)
{
    uint32_t hash = 2166136261U;
    size_t i;
    for (i = 0; i < n; ++i) {
        hash ^= p[i];
        hash *= 16777619U;
    }
    return hash;
}

static size_t count_nonzero(const uint8_t *p, size_t n)
{
    size_t i, count = 0;
    for (i = 0; i < n; ++i)
        if (p[i] != 0)
            ++count;
    return count;
}

static int bytes_are_value(const uint8_t *p, size_t n, uint8_t value)
{
    size_t i;
    for (i = 0; i < n; ++i)
        if (p[i] != value)
            return 0;
    return 1;
}

static void copy_printable(char *out, size_t out_size,
                           const uint8_t *in, size_t in_size)
{
    size_t i, end = in_size;
    if (out_size == 0)
        return;
    if (end >= out_size)
        end = out_size - 1U;

    for (i = 0; i < end; ++i) {
        uint8_t ch = in[i];
        out[i] = (ch >= 32U && ch <= 126U) ? (char)ch : '.';
    }
    while (end > 0 && (out[end - 1U] == ' ' || out[end - 1U] == '.'))
        --end;
    out[end] = '\0';
}

static void dump_hex(const char *label, const uint8_t *p, size_t n)
{
    size_t i;
    diag_printf("%s (%zu bytes):", label, n);
    for (i = 0; i < n; ++i) {
        if ((i % 16U) == 0U)
            diag_printf("\n  %04zx:", i);
        diag_printf(" %02x", p[i]);
    }
    diag_printf("\n");
}

static const char *pairing_status_name(uint32_t status)
{
    static const char *names[] = {
        "PAIRED", "PAIRED_TO_ANOTHER", "NOT_PAIRED",
        "REGISTER_INCOMPLETE", "DELETE_INCOMPLETE",
        "FACTORY_PAIRED", "FACTORY_PAIRED_TO_ANOTHER"
    };
    return status < 7U ? names[status] : "UNKNOWN";
}

static const char *protocol_name(uint32_t protocol)
{
    switch (protocol) {
    case 0: return "PROTO_UNKNOWN";
    case 1: return "PROTO_UNSPECIFIED";
    case 2: return "PROTO_SCSI";
    case 3: return "PROTO_ATA";
    case 4: return "PROTO_ATAPI";
    case 5: return "PROTO_SATAPM";
    case 6: return "PROTO_SEMB";
    case 7: return "PROTO_NVME";
    default: return "PROTO_OTHER";
    }
}

static const char *transport_name(uint32_t transport)
{
    switch (transport) {
    case 0: return "XPORT_UNKNOWN";
    case 1: return "XPORT_UNSPECIFIED";
    case 2: return "XPORT_SPI";
    case 3: return "XPORT_FC";
    case 4: return "XPORT_SSA";
    case 5: return "XPORT_USB";
    case 6: return "XPORT_PPB";
    case 7: return "XPORT_ATA";
    case 8: return "XPORT_SAS";
    case 9: return "XPORT_SATA";
    case 10: return "XPORT_ISCSI";
    case 11: return "XPORT_SRP";
    case 12: return "XPORT_NVME";
    default: return "XPORT_OTHER";
    }
}

static const char *cam_status_name(uint32_t status)
{
    uint32_t masked = status & CAM_STATUS_MASK;
    if (masked >= 0x20U && masked <= 0x32U)
        return "UNASSIGNED_IN_SDK_v0.50";
    switch (masked) {
    case 0x00: return "CAM_REQ_INPROG";
    case 0x01: return "CAM_REQ_CMP";
    case 0x02: return "CAM_REQ_ABORTED";
    case 0x04: return "CAM_REQ_CMP_ERR";
    case 0x05: return "CAM_BUSY";
    case 0x06: return "CAM_REQ_INVALID";
    case 0x07: return "CAM_PATH_INVALID";
    case 0x08: return "CAM_DEV_NOT_THERE";
    case 0x0A: return "CAM_SEL_TIMEOUT";
    case 0x0B: return "CAM_CMD_TIMEOUT";
    case 0x0C: return "CAM_SCSI_STATUS_ERROR";
    case 0x10: return "CAM_AUTOSENSE_FAIL";
    case 0x11: return "CAM_NO_HBA";
    case 0x12: return "CAM_DATA_RUN_ERR";
    case 0x15: return "CAM_CCB_LEN_ERR";
    case 0x16: return "CAM_PROVIDE_FAIL";
    case 0x1A: return "CAM_REQ_TOO_BIG";
    case 0x1B: return "CAM_REQUEUE_REQ";
    default: return "OTHER_OR_TARGET_SPECIFIC";
    }
}

static void log_status_word(const char *label, uint32_t status)
{
    log_event("%s=0x%08x masked=0x%02x name=%s autosense_valid=%u dev_qfrzn=%u release_simq=%u sim_queued=%u qos_valid=%u",
              label, status, status & CAM_STATUS_MASK, cam_status_name(status),
              (status & CAM_AUTOSNS_VALID) != 0U,
              (status & 0x40U) != 0U,
              (status & 0x100U) != 0U,
              (status & 0x200U) != 0U,
              (status & 0x400U) != 0U);
}

static void log_node_stat(const char *path)
{
    struct stat st;
    int rc, saved;
    errno = 0;
    rc = stat(path, &st);
    saved = rc < 0 ? errno : 0;
    if (rc == 0) {
        log_event("[NODE] stat %s PASS mode=0%o rdev=0x%llx size=%lld",
                  path, (unsigned)st.st_mode,
                  (unsigned long long)st.st_rdev, (long long)st.st_size);
    } else {
        log_event("[NODE] stat %s FAIL rc=%d errno=%d (%s)",
                  path, rc, saved, strerror(saved));
    }
}

static int ddd_ioctl(uint32_t command, void *output, uint32_t output_size,
                     uint32_t *driver_result)
{
    ddd_ioctl_arg_t arg;
    int fd, rc, saved;

    memset(&arg, 0, sizeof(arg));
    arg.input_size = 0;
    arg.input_buffer = NULL;
    arg.output_size = (int32_t)output_size;
    arg.output_buffer = output;

    log_event("[DDD] open /dev/ddd for ioctl=0x%08x; in_size=0 in_ptr=NULL out_size=%u",
              command, output_size);
    fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) {
        saved = errno;
        log_event("[DDD] open /dev/ddd FAIL errno=%d (%s)", saved, strerror(saved));
        *driver_result = UINT32_MAX;
        return -1;
    }

    errno = 0;
    rc = ioctl(fd, command, &arg);
    saved = rc < 0 ? errno : 0;
    *driver_result = arg.driver_result;
    log_event("[DDD] ioctl=0x%08x rc=%d errno=%d (%s) driver_result=0x%08x arg_size=0x%zx",
              command, rc, saved, saved ? strerror(saved) : "none",
              arg.driver_result, sizeof(arg));

    if (close(fd) < 0)
        log_event("[DDD] close fd failed errno=%d (%s)", errno, strerror(errno));
    return rc;
}

static void log_ccb_header(const char *phase, const uint8_t *frame)
{
    uint32_t status = read_u32(frame, 0x54U);
    uint32_t flags = read_u32(frame, 0x70U);

    log_event("[CCB:%s] priority=%u generation=%u index=%d retry_count=%u",
              phase, read_u32(frame, 0x00U), read_u32(frame, 0x04U),
              (int32_t)read_u32(frame, 0x08U), read_u32(frame, 0x40U));
    log_event("[CCB:%s] func_code=0x%08x status=0x%08x path_ptr_nonnull=%u path_id=%u target_id=%u target_lun=%llu",
              phase, read_u32(frame, 0x50U), status,
              read_u64(frame, 0x58U) != 0U,
              read_u32(frame, 0x60U), read_u32(frame, 0x64U),
              (unsigned long long)read_u64(frame, 0x68U));
    log_event("[CCB:%s] flags=0x%08x xflags=0x%08x timeout_ms=%u PASS_ERR_RECOVER=%u DEV_QFRZDIS=%u DIS_AUTODISC=%u",
              phase, flags, read_u32(frame, 0x74U), read_u32(frame, 0xB0U),
              (flags & CAM_PASS_ERR_RECOVER) != 0U,
              (flags & CAM_DEV_QFRZDIS) != 0U,
              (flags & CAM_DIS_AUTODISC) != 0U);
    if (phase[0] == 'A')
        log_status_word("[CCB:AFTER] completion", status);
}

static int is_pointer_region(size_t offset)
{
    if ((offset >= 0x10U && offset < 0x50U) ||
        (offset >= 0x48U && offset < 0x50U) ||
        (offset >= 0x58U && offset < 0x60U) ||
        (offset >= 0x78U && offset < 0xB0U) ||
        (offset >= 0xC8U && offset < 0xE0U) ||
        (offset >= 0x200U && offset < 0x208U))
        return 1;
    return 0;
}

static void log_ccb_diff(const uint8_t *before, const uint8_t *after)
{
    size_t i, changed = 0, scalar_changed = 0, pointer_region_changed = 0;
    size_t printed = 0;

    for (i = 0; i < CAM_FRAME_SIZE; ++i) {
        if (before[i] == after[i])
            continue;
        ++changed;
        if (is_pointer_region(i)) {
            ++pointer_region_changed;
        } else {
            ++scalar_changed;
            if (printed < 48U) {
                diag_printf("[CCB:DIFF] +0x%03zx %02x -> %02x\n",
                            i, before[i], after[i]);
                ++printed;
            }
        }
    }
    log_event("[CCB:DIFF] changed_bytes=%zu scalar_changed=%zu pointer_region_changed=%zu%s",
              changed, scalar_changed, pointer_region_changed,
              scalar_changed > printed ? " scalar_changes_truncated_after_48" : "");
}

static int frame_guards_ok(const guarded_frame_t *guarded)
{
    return bytes_are_value(guarded->allocation, CAM_GUARD_SIZE, 0xA5U) &&
           bytes_are_value(guarded->frame + CAM_FRAME_SIZE, CAM_GUARD_SIZE, 0x5AU);
}

static int frame_allocate(guarded_frame_t *guarded)
{
    size_t total = CAM_FRAME_SIZE + (CAM_GUARD_SIZE * 2U);
    if (posix_memalign((void **)&guarded->allocation, 32U, total) != 0)
        return -1;
    guarded->frame = guarded->allocation + CAM_GUARD_SIZE;
    memset(guarded->allocation, 0xA5, CAM_GUARD_SIZE);
    memset(guarded->frame, 0, CAM_FRAME_SIZE);
    memset(guarded->frame + CAM_FRAME_SIZE, 0x5A, CAM_GUARD_SIZE);
    return 0;
}

static void frame_release(guarded_frame_t *guarded)
{
    free(guarded->allocation);
    guarded->allocation = NULL;
    guarded->frame = NULL;
}

static ioctl_result_t cam_ioctl_submit(int fd, unsigned long command,
                                       uint8_t *frame, const char *label)
{
    ioctl_result_t result;
    uint8_t *before = (uint8_t *)malloc(CAM_FRAME_SIZE);

    result.rc = -1;
    result.error_number = ENOMEM;
    if (before == NULL) {
        log_event("[%s] snapshot allocation FAILED", label);
        return result;
    }

    memcpy(before, frame, CAM_FRAME_SIZE);
    log_event("[%s] submit ioctl=0x%08lx ccb_size=0x%x", label, command, CAM_FRAME_SIZE);
    log_ccb_header("BEFORE", frame);

    errno = 0;
    result.rc = ioctl(fd, command, frame);
    result.error_number = result.rc < 0 ? errno : 0;

    log_event("[%s] ioctl rc=%d errno=%d (%s)",
              label, result.rc, result.error_number,
              result.error_number ? strerror(result.error_number) : "none");
    log_ccb_header("AFTER", frame);
    log_ccb_diff(before, frame);
    free(before);
    return result;
}

static void log_path_inquiry(const uint8_t *frame)
{
    char dev_name[17], sim_vid[17], hba_vid[17];
    uint32_t protocol = read_u32(frame, CAM_PROTO_OFFSET);
    uint32_t transport = read_u32(frame, CAM_TRANSPORT_OFFSET);

    copy_printable(dev_name, sizeof(dev_name), frame + CAM_DEV_NAME_OFFSET, 16U);
    copy_printable(sim_vid, sizeof(sim_vid), frame + 0x0F4U, 16U);
    copy_printable(hba_vid, sizeof(hba_vid), frame + 0x104U, 16U);

    log_event("[PATH_INQ] version=%u hba_inquiry=0x%02x target_support=0x%04x hba_misc=0x%08x",
              frame[0xC8U], frame[0xC9U],
              (unsigned)((uint16_t)frame[0xCAU] | ((uint16_t)frame[0xCBU] << 8)),
              read_u32(frame, 0xCCU));
    log_event("[PATH_INQ] dev_name='%s' unit=%u bus_id=%u hpath_id=%u initiator_id=%u",
              dev_name, read_u32(frame, CAM_UNIT_OFFSET),
              read_u32(frame, CAM_BUS_ID_OFFSET),
              read_u32(frame, CAM_HPATH_ID_OFFSET),
              read_u32(frame, CAM_INITIATOR_OFFSET));
    log_event("[PATH_INQ] protocol=%u(%s) protocol_version=%u transport=%u(%s) transport_version=%u maxio=%u",
              protocol, protocol_name(protocol), read_u32(frame, 0x134U),
              transport, transport_name(transport), read_u32(frame, 0x13CU),
              read_u32(frame, CAM_MAXIO_OFFSET));
    log_event("[PATH_INQ] SIM='%s' HBA='%s' base_speed=%uKB/s",
              sim_vid, hba_vid, read_u32(frame, 0x12CU));
    log_event("[PATH_INQ] target_max=%u lun_max=%u async_flags=0x%08x",
              read_u32(frame, 0xE0U), read_u32(frame, 0xE4U),
              read_u32(frame, 0xE8U));
    log_event("[PATH_INQ] hba_vendor=0x%04x hba_device=0x%04x hba_subvendor=0x%04x hba_subdevice=0x%04x",
              (unsigned)((uint16_t)frame[0x1C4U] | ((uint16_t)frame[0x1C5U] << 8)),
              (unsigned)((uint16_t)frame[0x1C6U] | ((uint16_t)frame[0x1C7U] << 8)),
              (unsigned)((uint16_t)frame[0x1C8U] | ((uint16_t)frame[0x1C9U] << 8)),
              (unsigned)((uint16_t)frame[0x1CAU] | ((uint16_t)frame[0x1CBU] << 8)));
}

static void log_get_device_type(const uint8_t *frame)
{
    const uint8_t *inq = frame + 0xCCU;
    char vendor[9], product[17], revision[5];
    uint32_t protocol = read_u32(frame, 0xC8U);

    copy_printable(vendor, sizeof(vendor), inq + 8U, 8U);
    copy_printable(product, sizeof(product), inq + 16U, 16U);
    copy_printable(revision, sizeof(revision), inq + 32U, 4U);

    log_event("[GDEV_TYPE] protocol=%u(%s) peripheral_type=0x%02x removable=%u version=0x%02x response_format=0x%02x additional_length=%u",
              protocol, protocol_name(protocol), inq[0] & 0x1FU,
              (inq[1] & 0x80U) != 0U, inq[2], inq[3], inq[4]);
    log_event("[GDEV_TYPE] inquiry_identity vendor='%s' product='%s' revision='%s'",
              vendor, product, revision);
}

static void log_scsi_ccb(const char *label, const uint8_t *frame)
{
    uint8_t cdb_len = frame[0x1E1U];
    uint8_t sense_len = frame[0x1E0U];
    uint8_t scsi_status = frame[0x1E4U];
    uint8_t sense_resid = frame[0x1E5U];
    uint32_t resid = read_u32(frame, 0x1E8U);
    uint64_t data_pointer = read_u64(frame, 0xD8U);
    uint32_t data_length = read_u32(frame, 0xE0U);
    const uint8_t *sense = frame + 0xE4U;
    size_t sense_nonzero = count_nonzero(sense, CAM_SENSE_SIZE);

    log_event("[%s] scsi_fields data_ptr_nonnull=%u data_ptr_alignment=%u dxfer_len=%u",
              label, data_pointer != 0U,
              data_pointer ? (unsigned)(data_pointer & 31U) : 0U,
              data_length);
    log_event("[%s] scsi_fields sense_len=%u cdb_len=%u sglist_count=%u scsi_status=0x%02x sense_resid=%u resid=%u",
              label, sense_len, cdb_len,
              (unsigned)((uint16_t)frame[0x1E2U] | ((uint16_t)frame[0x1E3U] << 8)),
              scsi_status, sense_resid, resid);
    log_event("[%s] sense bytes_nonzero=%zu hash_fnv1a=0x%08x autosense_valid=%u",
              label, sense_nonzero, fnv1a32(sense, CAM_SENSE_SIZE),
              (read_u32(frame, 0x54U) & CAM_AUTOSNS_VALID) != 0U);
    if (sense_nonzero != 0U)
        dump_hex("SCSI sense preview (first 64 of 252 bytes)", sense, 64U);
    if (cdb_len != 0U) {
        size_t shown = cdb_len > 16U ? 16U : cdb_len;
        dump_hex("SCSI embedded CDB", frame + 0x1F0U, shown);
    }
}

static int data_guard_ok(const uint8_t *allocation)
{
    return bytes_are_value(allocation + CAM_DATA_SIZE, CAM_GUARD_SIZE, 0xD3U);
}

static int run_scsi_probe(int pass_fd, uint8_t *frame,
                          uint64_t path_tuple_60, uint64_t path_tuple_68,
                          int is_inquiry, int enable_recovery)
{
    const char *command_name = is_inquiry ? "SCSI_INQUIRY" : "TEST_UNIT_READY";
    uint8_t cdb[6] = {0, 0, 0, 0, 0, 0};
    uint8_t *data_allocation = NULL;
    uint8_t *data = NULL;
    uint32_t flags, retry_count;
    uint32_t cam_status;
    uint8_t scsi_status;
    int data_ok = 1;
    ioctl_result_t result;

    if (is_inquiry) {
        if (posix_memalign((void **)&data_allocation, 32U,
                           CAM_DATA_SIZE + CAM_GUARD_SIZE) != 0) {
            log_event("[%s] data allocation FAILED", command_name);
            return -1;
        }
        data = data_allocation;
        memset(data, 0, CAM_DATA_SIZE);
        memset(data + CAM_DATA_SIZE, 0xD3, CAM_GUARD_SIZE);
        cdb[0] = 0x12U;
        cdb[4] = (uint8_t)CAM_DATA_SIZE;
    }

    memset(frame, 0, CAM_FRAME_SIZE);
    retry_count = enable_recovery ? 3U : 0U;
    write_u32(frame, 0x40U, retry_count);

    /*
     * Keep ShellCore's observed tuple transformation in the user CCB.
     * The pass peripheral may initialize the effective kernel CCB path
     * from its own periph->path; the returned CCB tuple is logged separately.
     */
    write_u64(frame, 0x60U, swap_u32_halves(path_tuple_60));
    write_u64(frame, 0x68U, path_tuple_68);

    write_u32(frame, 0x50U, XPT_SCSI_IO);
    write_u32(frame, 0xB0U, 10000U);
    write_u64(frame, 0xD8U, (uint64_t)(uintptr_t)data);
    write_u32(frame, 0xE0U, is_inquiry ? CAM_DATA_SIZE : 0U);

    /* Match ShellCore's full ccb_scsiio sense buffer request. */
    write_u8(frame, 0x1E0U, (uint8_t)CAM_SENSE_SIZE);
    write_u8(frame, 0x1E1U, (uint8_t)sizeof(cdb));
    memcpy(frame + 0x1F0U, cdb, sizeof(cdb));

    flags = (is_inquiry ? CAM_DIR_IN : CAM_DIR_NONE) | CAM_DEV_QFRZDIS;
    if (enable_recovery)
        flags |= CAM_PASS_ERR_RECOVER;
    write_u32(frame, 0x70U, flags);

    log_event("------------------------------------------------------------");
    log_event("[%s] CASE=%s recovery retry_count=%u flags=0x%08x data_length=%u sense_request=%u cdb_length=%u",
              command_name, enable_recovery ? "ON" : "OFF",
              retry_count, flags, is_inquiry ? CAM_DATA_SIZE : 0U,
              CAM_SENSE_SIZE, (unsigned)sizeof(cdb));
    log_event("[%s] user_tuple path_id=%u target_id=%u lun=%llu; effective pass path is kernel-owned",
              command_name, read_u32(frame, 0x60U), read_u32(frame, 0x64U),
              (unsigned long long)read_u64(frame, 0x68U));
    log_event("[%s] data_buffer=%s aligned32=%u guard=0xD3",
              command_name, data ? "ALLOCATED" : "NULL",
              data ? (((uintptr_t)data & 31U) == 0U) : 1U);
    dump_hex("SCSI CDB request", cdb, sizeof(cdb));

    result = cam_ioctl_submit(pass_fd, CAMIOCOMMAND, frame, command_name);
    log_scsi_ccb(command_name, frame);

    cam_status = read_u32(frame, 0x54U);
    scsi_status = frame[0x1E4U];
    if (data != NULL) {
        data_ok = data_guard_ok(data_allocation);
        log_event("[%s] data_result bytes_nonzero=%zu hash_fnv1a=0x%08x guard_ok=%u",
                  command_name, count_nonzero(data, CAM_DATA_SIZE),
                  fnv1a32(data, CAM_DATA_SIZE), data_ok);
        dump_hex("SCSI INQUIRY response buffer (96 bytes)", data, CAM_DATA_SIZE);
        if ((cam_status & CAM_STATUS_MASK) == CAM_REQ_CMP &&
            scsi_status == 0U && count_nonzero(data, CAM_DATA_SIZE) != 0U) {
            char vendor[9], product[17], revision[5];
            copy_printable(vendor, sizeof(vendor), data + 8U, 8U);
            copy_printable(product, sizeof(product), data + 16U, 16U);
            copy_printable(revision, sizeof(revision), data + 32U, 4U);
            log_event("[%s] parsed_identity vendor='%s' product='%s' revision='%s'",
                      command_name, vendor, product, revision);
        }
    }

    if (data != NULL)
        free(data_allocation);

    log_event("[%s] SUMMARY ioctl_rc=%d errno=%d cam=0x%08x(%s) scsi_status=0x%02x data_guard_ok=%u",
              command_name, result.rc, result.error_number, cam_status,
              cam_status_name(cam_status), scsi_status, data_ok);
    return 0;
}

static int cam_diagnostics(void)
{
    guarded_frame_t guarded = {0};
    uint8_t *frame;
    int xpt_fd = -1, pass_fd = -1;
    int rc = -1;
    ioctl_result_t result;
    char pass_name[17] = {0};
    char pass_path[64];
    uint32_t gdevlist_status, gdevlist_ccb_status, unit;
    uint32_t path_status, device_type_status;
    uint64_t path_tuple_60, path_tuple_68;

    log_event("[CAM] BEGIN diagnostics CAM_VERSION=0x19 ccb_size=0x%x", CAM_FRAME_SIZE);
    log_node_stat("/dev/xpt0");
    log_node_stat("/dev/cd0");
    log_node_stat("/dev/pass0");

    xpt_fd = open("/dev/xpt0", O_RDWR);
    if (xpt_fd < 0) {
        int saved = errno;
        log_event("[CAM] open /dev/xpt0 FAILED errno=%d (%s)", saved, strerror(saved));
        goto cleanup;
    }
    log_event("[CAM] open /dev/xpt0 PASS");

    if (frame_allocate(&guarded) < 0) {
        log_event("[CAM] guarded CCB allocation FAILED");
        goto cleanup;
    }
    frame = guarded.frame;
    log_event("[CAM] guarded CCB allocated size=0x%x leading_guard=0xA5 trailing_guard=0x5A alignment32=%u",
              CAM_FRAME_SIZE, ((uintptr_t)frame & 31U) == 0U);

    /* CAMGETPASSTHRU: ask the XPT layer for ShellCore's 'cd' peripheral. */
    write_u32(frame, 0x50U, XPT_GDEVLIST);
    memcpy(frame + 0xC8U, "cd", 3U);
    write_u32(frame, 0xD8U, 0U);
    result = cam_ioctl_submit(xpt_fd, CAMGETPASSTHRU, frame, "CAMGETPASSTHRU");
    if (result.rc < 0) {
        log_event("[CAMGETPASSTHRU] STOP: ioctl failed");
        goto cleanup;
    }

    gdevlist_ccb_status = read_u32(frame, 0x54U);
    gdevlist_status = read_u32(frame, 0xE4U);
    memcpy(pass_name, frame + 0xC8U, 16U);
    unit = read_u32(frame, 0xD8U);
    log_event("[CAMGETPASSTHRU] CCB_status=0x%08x(%s) list_status=%u returned_name='%.16s' unit=%u",
              gdevlist_ccb_status, cam_status_name(gdevlist_ccb_status),
              gdevlist_status, pass_name, unit);

    if ((gdevlist_ccb_status & CAM_STATUS_MASK) != CAM_REQ_CMP ||
        gdevlist_status == 3U || pass_name[0] == '\0') {
        log_event("[CAMGETPASSTHRU] STOP: response failed validation");
        goto cleanup;
    }

    if (snprintf(pass_path, sizeof(pass_path), "/dev/%.16s%u", pass_name, unit) < 0) {
        log_event("[CAM] pass path formatting failed");
        goto cleanup;
    }
    log_event("[CAM] resolved pass-through node=%s", pass_path);
    log_node_stat(pass_path);

    pass_fd = open(pass_path, O_RDWR);
    if (pass_fd < 0) {
        int saved = errno;
        log_event("[CAM] open %s FAILED errno=%d (%s)", pass_path, saved, strerror(saved));
        goto cleanup;
    }
    log_event("[CAM] open %s PASS", pass_path);

    /* XPT_PATH_INQ on the pass peripheral. */
    memset(frame, 0, CAM_FRAME_SIZE);
    write_u32(frame, 0x50U, XPT_PATH_INQ);
    result = cam_ioctl_submit(pass_fd, CAMIOCOMMAND, frame, "PATH_INQUIRY");
    if (result.rc < 0) {
        log_event("[PATH_INQ] STOP: ioctl failed");
        goto cleanup;
    }
    path_status = read_u32(frame, 0x54U);
    if ((path_status & CAM_STATUS_MASK) != CAM_REQ_CMP) {
        log_event("[PATH_INQ] STOP: CAM completion is not CAM_REQ_CMP");
        goto cleanup;
    }

    path_tuple_60 = read_u64(frame, 0x60U);
    path_tuple_68 = read_u64(frame, 0x68U);
    log_event("[PATH_INQ] returned tuple path_id=%u target_id=%u lun=%llu",
              read_u32(frame, 0x60U), read_u32(frame, 0x64U),
              (unsigned long long)path_tuple_68);
    log_path_inquiry(frame);

    /* XPT_GDEV_TYPE using ShellCore's tuple restoration. */
    memset(frame, 0, CAM_FRAME_SIZE);
    write_u32(frame, 0x50U, XPT_GDEV_TYPE);
    write_u64(frame, 0x60U, swap_u32_halves(path_tuple_60));
    write_u64(frame, 0x68U, path_tuple_68);
    result = cam_ioctl_submit(pass_fd, CAMIOCOMMAND, frame, "GET_DEVICE_TYPE");
    if (result.rc < 0) {
        log_event("[GDEV_TYPE] STOP: ioctl failed");
        goto cleanup;
    }
    device_type_status = read_u32(frame, 0x54U);
    if ((device_type_status & CAM_STATUS_MASK) != CAM_REQ_CMP) {
        log_event("[GDEV_TYPE] STOP: CAM completion is not CAM_REQ_CMP");
        goto cleanup;
    }
    log_get_device_type(frame);

    /*
     * Paired matrix. The only variable changed between each pair is the
     * CAM_PASS_ERR_RECOVER policy. Every command is read-only.
     */
    (void)run_scsi_probe(pass_fd, frame, path_tuple_60, path_tuple_68, 0, 0);
    (void)run_scsi_probe(pass_fd, frame, path_tuple_60, path_tuple_68, 0, 1);
    (void)run_scsi_probe(pass_fd, frame, path_tuple_60, path_tuple_68, 1, 0);
    (void)run_scsi_probe(pass_fd, frame, path_tuple_60, path_tuple_68, 1, 1);

    if (!frame_guards_ok(&guarded))
        log_event("[CAM] FATAL: CCB allocation guard CORRUPTED");
    else
        log_event("[CAM] CCB allocation guards intact");

    rc = 0;

cleanup:
    if (pass_fd >= 0 && close(pass_fd) < 0)
        log_event("[CAM] close pass fd failed errno=%d (%s)", errno, strerror(errno));
    if (xpt_fd >= 0 && close(xpt_fd) < 0)
        log_event("[CAM] close xpt fd failed errno=%d (%s)", errno, strerror(errno));
    if (guarded.allocation != NULL) {
        if (!frame_guards_ok(&guarded))
            log_event("[CAM] cleanup: CCB allocation guard CORRUPTED");
        frame_release(&guarded);
    }
    log_event("[CAM] END diagnostics rc=%d", rc);
    return rc;
}

int main(void)
{
    uint64_t firmware;
    uint8_t nonce[16] = {0};
    uint32_t driver_result = 0;
    uint32_t initial_status = UINT32_MAX;
    uint32_t final_status = UINT32_MAX;
    int nonce_rc, initial_status_rc, final_status_rc, cam_rc;
    int nonce_nonzero;
    char log_path[256] = {0};
    char notification[512];
    time_t started = time(NULL);
    int log_rc;

    log_rc = log_open(log_path, sizeof(log_path));
    if (log_rc != 0) {
        int saved = errno;
        (void)snprintf(log_path, sizeof(log_path), "LOG_OPEN_FAILED errno=%d (%s)",
                       saved, strerror(saved));
    }

    diag_printf("============================================================\n");
    log_event("DDD Reader v1.2.0-rc.1 — ROBUST READ-ONLY DIAGNOSTICS");
    log_event("timestamp_unix=%lld pid=%ld firmware_code=0x%llx",
              (long long)started, (long)getpid(),
              (unsigned long long)(uint64_t)kernel_get_fw_version());
    log_event("scope=READ_ONLY; no registration/deletion IOCTL; no certificate bytes logged; no pairing writes");
    log_event("log_path=%s log_open=%s", log_path, log_rc == 0 ? "PASS" : "FAIL");
    log_event("ABI sizes: pointer=%zu DDD_ioctl_arg=0x%zx CAM_CCB=0x%x sense_buffer=%u",
              sizeof(void *), sizeof(ddd_ioctl_arg_t), CAM_FRAME_SIZE, CAM_SENSE_SIZE);

    (void)snprintf(notification, sizeof(notification),
                   "DDD Reader v1.2.0-rc.1 started. Log: %s", log_path);
    {
        typedef struct { char reserved[45]; char message[3075]; } notify_request_t;
        extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
        notify_request_t req;
        memset(&req, 0, sizeof(req));
        (void)snprintf(req.message, sizeof(req.message), "%s", notification);
        (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
    }

    log_node_stat("/dev/ddd");
    nonce_rc = ddd_ioctl(DDD_GET_NONCE, nonce, sizeof(nonce), &driver_result);
    nonce_nonzero = (int)count_nonzero(nonce, sizeof(nonce));
    log_event("[DDD] GET_NONCE result rc=%d driver_result=0x%08x output_len=16 nonzero_bytes=%d nonce_value=REDACTED",
              nonce_rc, driver_result, nonce_nonzero);
    memset(nonce, 0, sizeof(nonce));

    initial_status_rc = ddd_ioctl(DDD_GET_PAIRING_STATUS, &initial_status,
                                  sizeof(initial_status), &driver_result);
    log_event("[DDD] INITIAL_STATUS rc=%d driver_result=0x%08x raw=%u name=%s",
              initial_status_rc, driver_result, initial_status,
              pairing_status_name(initial_status));

    cam_rc = cam_diagnostics();

    final_status_rc = ddd_ioctl(DDD_GET_PAIRING_STATUS, &final_status,
                                sizeof(final_status), &driver_result);
    log_event("[DDD] FINAL_STATUS rc=%d driver_result=0x%08x raw=%u name=%s",
              final_status_rc, driver_result, final_status,
              pairing_status_name(final_status));

    log_event("[RESULT] nonce_rc=%d initial_status_rc=%d cam_rc=%d final_status_rc=%d pairing_before=%u pairing_after=%u",
              nonce_rc, initial_status_rc, cam_rc, final_status_rc,
              initial_status, final_status);
    log_event("[RESULT] diagnostic_complete=1 pairing_state_modified=NO");
    log_event("log_complete=1");
    diag_printf("============================================================\n");

    (void)snprintf(notification, sizeof(notification),
                   "DDD Reader v1.2.0-rc.1 complete. Pairing=%s. Log: %s",
                   pairing_status_name(final_status), log_path);
    {
        typedef struct { char reserved[45]; char message[3075]; } notify_request_t;
        extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
        notify_request_t req;
        memset(&req, 0, sizeof(req));
        (void)snprintf(req.message, sizeof(req.message), "%s", notification);
        (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
    }

    log_close();
    /* Exit code indicates successful diagnostic execution, not drive readiness. */
    return 0;
}
