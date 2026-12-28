#define _POSIX_C_SOURCE 200112L

/*
 * DDD Reader v1.1.9 — CAM/CCB raw diagnostics and read-only SCSI INQUIRY for PS5 FW 13.40.
 *
 * Performs only:
 *   - firmware identification;
 *   - read-only DDD nonce and pairing-status queries;
 *   - CAM passthrough discovery, Path Inquiry, and Get Device Type.
 *
 * Does NOT submit a registration request, contact Sony, validate a pairing
 * response, modify pairing state, delete/unpair, alter credentials, or update
 * firmware. No certificate command is issued. SCSI INQUIRY is issued as a read-only identification command.
 *
 * CAM ioctl envelope offsets are mapped from ShellCore stack layout.
 * CAMGETPASSTHRU and CAMIOCOMMAND use distinct response layouts. CAMIOCOMMAND CCB completion is read at +0x54. SCSI INQUIRY is sent as a read-only identification command.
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
#include <stdarg.h>
#include <time.h>
#include <sys/stat.h>
#include <ps5/kernel.h>
typedef struct { char reserved[45]; char message[3075]; } notify_request_t;
extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
static void notify_user(const char *message) { notify_request_t req; memset(&req, 0, sizeof(req)); (void)snprintf(req.message, sizeof(req.message), "%s", message); (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0); }

static FILE *g_log_file;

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

static int diag_log_open(char *path, size_t path_size)
{
    time_t now = time(NULL);
    int n;

    if (mkdir("/data/ddd_drive", 0775) < 0 && errno != EEXIST)
        return -1;
    if (mkdir("/data/ddd_drive/logs", 0775) < 0 && errno != EEXIST)
        return -1;

    n = snprintf(path, path_size,
                 "/data/ddd_drive/logs/ddd_reader_v1.1.9_%lld_%ld.log",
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

static void diag_log_close(void)
{
    if (g_log_file != NULL) {
        (void)fflush(g_log_file);
        (void)fclose(g_log_file);
        g_log_file = NULL;
    }
}

static void dump_hex(const char *label, const uint8_t *p, size_t n);


#define DDD_GET_NONCE          0xC0284401UL
#define DDD_GET_PAIRING_STATUS 0xC0284406UL
#define CAMIOCOMMAND           0xC4E01902UL
#define CAM_CCB_SIZE           0x4E0
#define CAM_DIR_IN              0x00000040U
#define CAM_DIR_NONE             0x000000C0U
#define CAM_DEV_QFRZDIS         0x00000400U
#define CAM_PASS_ERR_RECOVER    0x00010000U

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

    diag_printf("[DDD] open /dev/ddd; ioctl=0x%08x output_size=%u output_ptr=%p\n",
                cmd, out_len, out);
    fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) {
        *sys_errno = errno;
        diag_printf("[DDD] open failed: errno=%d (%s)\n", *sys_errno, strerror(*sys_errno));
        return -1;
    }
    diag_printf("[DDD] open success fd=%d\n", fd);
    errno = 0;
    rc = ioctl(fd, cmd, &a);
    *sys_errno = rc < 0 ? errno : 0;
    *driver_result = a.driver_result;
    diag_printf("[DDD] ioctl end rc=%d errno=%d (%s) driver_result=0x%08x "
                "arg={in_size=%d in_ptr=%p out_size=%d out_ptr=%p}\n",
                rc, *sys_errno, *sys_errno ? strerror(*sys_errno) : "none",
                *driver_result, a.input_size, a.input_buffer, a.output_size, a.output_buffer);
    dump_hex("DDD ioctl output buffer", (const uint8_t *)out, out_len);
    if (close(fd) < 0)
        diag_printf("[DDD] close fd=%d failed: errno=%d (%s)\n", fd, errno, strerror(errno));
    return rc;
}

#define CAMGETPASSTHRU 0xC4E01903UL
#define CAM_FRAME_SIZE 0x4E0

static void hex_preview(char *out, size_t out_size, const uint8_t *p, size_t n)
{
    size_t i, used = 0;
    for (i = 0; i < n && used + 4U < out_size; ++i) {
        int written = snprintf(out + used, out_size - used, "%02x ", p[i]);
        if (written < 0) break;
        used += (size_t)written;
    }
    if (used > 0 && used < out_size) out[used - 1U] = '\0';
}

static void dump_hex(const char *label, const uint8_t *p, size_t n)
{
    size_t i;
    diag_printf("%s (%zu bytes):", label, n);
    for (i = 0; i < n; ++i) {
        if ((i % 16U) == 0U) diag_printf("\n  %04zx:", i);
        diag_printf(" %02x", p[i]);
    }
    diag_printf("\n");
}
static uint64_t swap_u32_halves(uint64_t value)
{
 return (value << 32) | (value >> 32);
}

static int cam_discovery(char *detail, size_t n) {
 int xpt=open("/dev/xpt0",O_RDWR), pass=-1, rc, saved;
 uint8_t *frame=NULL; char name[17]={0}, path[64]; uint32_t unit,gdevlist_status,gdevlist_ccb_status, ccb_status, device_type_status; uint64_t path_tuple_60, path_tuple_68;
 diag_printf("[CAM] open /dev/xpt0\n");
 if(xpt<0){saved=errno;diag_printf("[CAM] open /dev/xpt0 failed errno=%d (%s)\n",saved,strerror(saved));snprintf(detail,n,"open /dev/xpt0: errno=%d (%s)",saved,strerror(saved));return -1;}
 diag_printf("[CAM] /dev/xpt0 opened fd=%d\n",xpt);
 if(posix_memalign((void**)&frame,32,CAM_FRAME_SIZE)!=0){diag_printf("[CAM] frame allocation failed size=0x%x alignment=32\n",CAM_FRAME_SIZE);close(xpt);snprintf(detail,n,"frame allocation failed");return -1;}
 diag_printf("[CAM] allocated CCB frame=%p size=0x%x alignment=32\n",(void*)frame,CAM_FRAME_SIZE);
 memset(frame,0,CAM_FRAME_SIZE);
 *(uint32_t*)(frame+0x50)=3;
 memcpy(frame+0xC8,"cd",3);
 *(uint32_t*)(frame+0xD8)=0;
 dump_hex("CAMGETPASSTHRU request header",frame+0x50,0x20);
 errno=0; rc=ioctl(xpt,CAMGETPASSTHRU,frame);
 saved=errno;
 diag_printf("[CAM] CAMGETPASSTHRU rc=%d errno=%d (%s)\n",rc,rc<0?saved:0,rc<0?strerror(saved):"none");
 dump_hex("CAMGETPASSTHRU response header",frame+0x50,0x20);
 dump_hex("CAMGETPASSTHRU response device entry",frame+0xC4,0x48);
 if(rc<0){saved=errno;snprintf(detail,n,"CAMGETPASSTHRU errno=%d (%s)",saved,strerror(saved));free(frame);close(xpt);return -2;}
 gdevlist_ccb_status=*(uint32_t*)(frame+0x54);
 diag_printf("[CAM] GDEVLIST CCB status=0x%08x masked=0x%02x status@E4=%u name='%.16s' unit=%u\n",
             gdevlist_ccb_status,gdevlist_ccb_status&0x3fU,*(uint32_t*)(frame+0xE4),(char*)(frame+0xC8),*(uint32_t*)(frame+0xD8));
 gdevlist_status=*(uint32_t*)(frame+0xE4);
 memcpy(name,frame+0xC8,16); unit=*(uint32_t*)(frame+0xD8);
 if ((gdevlist_ccb_status & 0x3fU) != 1U || gdevlist_status == 3U || !name[0]) {
  snprintf(detail,n,"CAMGETPASSTHRU rejected: ioctl rc=0; CCB status@0x54=0x%08x; GDEVLIST status@0xE4=%u; name='%s' unit=%u",
           gdevlist_ccb_status,gdevlist_status,name,unit);
  free(frame);close(xpt);return -3;
 }
 snprintf(path,sizeof(path),"/dev/%.16s%u",name,unit);
 diag_printf("[CAM] discovered pass-through path=%s\n",path);
 pass=open(path,O_RDWR);
 if(pass<0){saved=errno;diag_printf("[CAM] open %s failed errno=%d (%s)\n",path,saved,strerror(saved));snprintf(detail,n,"discovered %s; open errno=%d (%s)",path,saved,strerror(saved));free(frame);close(xpt);return -4;}
 memset(frame,0,CAM_FRAME_SIZE); *(uint32_t*)(frame+0x50)=4;
 dump_hex("CAM Path Inquiry request header",frame+0x50,0x20);
 errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame);
 saved=errno;
 diag_printf("[CAM] Path Inquiry rc=%d errno=%d (%s)\n",rc,rc<0?saved:0,rc<0?strerror(saved):"none");
 dump_hex("CAM Path Inquiry response header",frame+0x50,0x30);
 dump_hex("CAM Path Inquiry returned tuple",frame+0x60,0x10);
 if(rc<0){saved=errno;snprintf(detail,n,"Path Inquiry on %s failed: errno=%d (%s)",path,saved,strerror(saved));close(pass);free(frame);close(xpt);return -5;}
 ccb_status=*(uint32_t*)(frame+0x54);
 diag_printf("[CAM] Path Inquiry CCB status=0x%08x masked=0x%02x path_tuple60=0x%016llx path_tuple68=0x%016llx\n",
             ccb_status,ccb_status&0x3fU,(unsigned long long)*(uint64_t*)(frame+0x60),(unsigned long long)*(uint64_t*)(frame+0x68));
 /* ShellCore FUN_0159bb10 preserves the Path Inquiry CCB header tuple:
  * qword +0x60 is lane-swapped before reuse; qword +0x68 is copied as-is. */
 path_tuple_60=*(uint64_t*)(frame+0x60);
 path_tuple_68=*(uint64_t*)(frame+0x68);
 if ((ccb_status & 0x3fU) != 1U) {
  snprintf(detail,n,"CAM PASS: %s; Path Inquiry CCB status@0x54=0x%08x; returned header tuple@0x60=0x%016llx @0x68=0x%016llx; Get Device Type skipped (Path Inquiry not CAM_REQ_CMP)",path,ccb_status,(unsigned long long)path_tuple_60,(unsigned long long)path_tuple_68);
  close(pass);free(frame);close(xpt);return -10;
 }
 /* Reproduce ShellCore's dataflow: FUN_0159bb10 saves the Path Inquiry
  * header qword at +0x60, then FUN_0159b240 swaps its two 32-bit lanes
  * when restoring it. The +0x68 qword is restored unchanged. */
 memset(frame,0,CAM_FRAME_SIZE);
 *(uint32_t*)(frame+0x50)=2;
 *(uint64_t*)(frame+0x60)=swap_u32_halves(path_tuple_60);
 *(uint64_t*)(frame+0x68)=path_tuple_68;
 dump_hex("CAM Get Device Type request header",frame+0x50,0x30);
 errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame);
 saved=errno;
 diag_printf("[CAM] Get Device Type rc=%d errno=%d (%s)\n",rc,rc<0?saved:0,rc<0?strerror(saved):"none");
 diag_printf("[CAM] checkpoint: Get Device Type ioctl returned; bounded capture follows\n");
 dump_hex("CAM Get Device Type response status",frame+0x50,0x20);
 dump_hex("CAM Get Device Type response identification",frame+0xC4,0x48);
 dump_hex("CAM Get Device Type response extended identity",frame+0x1D8,0x30);
 if(rc<0){saved=errno;snprintf(detail,n,"CAM PASS: %s; Path Inquiry CCB=0x%08x; Get Device Type ioctl failed: errno=%d (%s)",path,ccb_status,saved,strerror(saved));close(pass);free(frame);close(xpt);return -6;}
 device_type_status=*(uint32_t*)(frame+0x54);
 diag_printf("[CAM] Get Device Type CCB status=0x%08x masked=0x%02x\n",
             device_type_status,device_type_status&0x3fU);
 if ((device_type_status & 0x3fU) != 1U) {
  snprintf(detail,n,"CAM PASS: %s; Path Inquiry CCB=0x%08x; Get Device Type ioctl returned rc=0 but CAM CCB status=0x%08x (not CAM_REQ_CMP); SCSI INQUIRY skipped",path,ccb_status,device_type_status);
  close(pass);free(frame);close(xpt);return -9;
 }
 {
  uint8_t *p=frame+0xC4; char raw[217]; size_t i; unsigned peripheral_type;
  for(i=0;i<72;i++) (void)snprintf(raw+i*3,4,"%02x ",p[i]);
  raw[sizeof(raw)-1]='\0';
  peripheral_type=(unsigned)(p[8]&0x1fU);
  snprintf(detail,n,"CAM PASS: %s; PI CCB=0x%08x; Get Device Type CAM_REQ_CMP; CCB=0x%08x; raw@0xC4=0x%02x; peripheral_type@0xCC=0x%02x; response[0xC4..0x10B]=%s",path,ccb_status,device_type_status,(unsigned)p[0],peripheral_type,raw);
 }

 /* Read-only no-data SCSI preflight. TEST UNIT READY does not read or write
  * media; it asks whether the addressed logical unit is ready. This isolates
  * transport/CAM behavior from INQUIRY's data-buffer mapping.
  */
 {
  uint32_t tur_status, tur_retry_after, tur_flags;
  uint8_t tur_scsi_status, tur_sense_len, tur_sense_resid;
  uint32_t tur_resid;
  uint8_t tur_sense[18];

  memset(frame,0,CAM_FRAME_SIZE);
  *(uint32_t*)(frame+0x40)=3; /* ccb_hdr.retry_count */
  *(uint64_t*)(frame+0x60)=path_tuple_60;
  *(uint64_t*)(frame+0x68)=path_tuple_68;
  *(uint32_t*)(frame+0x50)=0x901; /* XPT_SCSI_IO */
  *(uint32_t*)(frame+0xB0)=10000; /* 10 s */
  *(uint32_t*)(frame+0xE0)=0; /* no data transfer */
  *(uint8_t*)(frame+0x1E0)=18; /* autosense */
  *(uint8_t*)(frame+0x1E1)=6;  /* six-byte CDB */
  frame[0x1F0]=0x00;           /* TEST UNIT READY */
  tur_flags=CAM_DIR_NONE|CAM_DEV_QFRZDIS|CAM_PASS_ERR_RECOVER;
  *(uint32_t*)(frame+0x70)=tur_flags;

  diag_printf("[SCSI] TEST UNIT READY no-data preflight; retry_count=3 flags=0x%08x\\n",tur_flags);
  dump_hex("TEST UNIT READY request header",frame+0x50,0x30);
  dump_hex("TEST UNIT READY CDB",frame+0x1F0,6);
  errno=0;
  rc=ioctl(pass,CAMIOCOMMAND,frame);
  saved=errno;
  diag_printf("[CAM] TEST UNIT READY rc=%d errno=%d (%s)\\n",rc,rc<0?saved:0,rc<0?strerror(saved):"none");

  tur_status=*(uint32_t*)(frame+0x54);
  tur_scsi_status=frame[0x1E4];
  tur_sense_len=frame[0x1E0];
  tur_sense_resid=frame[0x1E5];
  tur_resid=*(uint32_t*)(frame+0x1E8);
  tur_retry_after=*(uint32_t*)(frame+0x40);
  memcpy(tur_sense,frame+0xE4,sizeof(tur_sense));

  diag_printf("[SCSI] TEST UNIT READY result: CAM_status=0x%08x masked=0x%02x SCSI_status=0x%02x sense_len=%u sense_resid=%u resid=%u retry_count_after=%u\\n",
    tur_status,tur_status&0x3fU,tur_scsi_status,tur_sense_len,tur_sense_resid,tur_resid,tur_retry_after);
  dump_hex("TEST UNIT READY sense data",tur_sense,sizeof(tur_sense));
  dump_hex("TEST UNIT READY response header",frame+0x50,0x30);
 }
 /* SCSI INQUIRY is a device-to-host transfer: CAM_DIR_IN (0x40).
  * ShellCore's certificate-read helper is a separate reference; do not
  * copy its direction flag into this request without matching semantics. */
 {
  uint8_t *data=(uint8_t*)NULL;
  uint32_t scsi_status, flags_before, flags_after, resid;
  uint32_t retry_count_before, retry_count_after;
  uint8_t scsi_status_byte, sense_len, sense_resid;
  uint8_t sense_preview[18];
  if(posix_memalign((void**)&data,32,96)!=0) {
   diag_printf("[SCSI] INQUIRY data buffer allocation failed size=96 alignment=32\n");
   snprintf(detail,n,"SCSI INQUIRY data buffer allocation failed");
   close(pass);free(frame);close(xpt);return -7;
  }
  memset(data,0,96);
  diag_printf("[SCSI] allocated response buffer=%p length=96\n",(void*)data);
  /* CAM v0x19 ccb_scsiio layout from PS5 Payload SDK v0.50:
   * ccb_scsiio offsets from SDK v0.50: sense_data=0xE4, sense_len=0x1E0,
   * cdb_len=0x1E1, scsi_status=0x1E4, sense_resid=0x1E5,
   * resid=0x1E8, embedded cdb_io=0x1F0. Do not set CAM_CDB_POINTER. */
  memset(frame,0,CAM_FRAME_SIZE);
  /* CAM_PASS_ERR_RECOVER requires an explicit retry_count. */
  retry_count_before=3;
  *(uint32_t*)(frame+0x40)=retry_count_before; /* ccb_hdr.retry_count */
  diag_printf("[SCSI] CAM_PASS_ERR_RECOVER retry_count=%u\n",retry_count_before);
  /* Preserve the discovered tuple in the user CCB for diagnostics.
   * The pass peripheral may bind the submitted CCB to its own kernel path. */
  *(uint64_t*)(frame+0x60)=path_tuple_60;
  *(uint64_t*)(frame+0x68)=path_tuple_68;
  diag_printf("[SCSI] using raw Path Inquiry tuple: path_id=%u target_id=%u lun=%llu\n",
              (uint32_t)path_tuple_60,(uint32_t)(path_tuple_60>>32),
              (unsigned long long)path_tuple_68);
  *(uint32_t*)(frame+0x50)=0x901;          /* XPT_SCSI_IO */
  *(uint32_t*)(frame+0xB0)=10000;          /* 10 s, ShellCore value */
  *(uint64_t*)(frame+0xD8)=(uint64_t)(uintptr_t)data;
  *(uint32_t*)(frame+0xE0)=96;
  *(uint8_t*)(frame+0x1E0)=18;              /* request SSD_MIN_SIZE autosense */
  *(uint8_t*)(frame+0x1E1)=6;              /* ccb_scsiio.cdb_len */
  frame[0x1F0]=0x12;                      /* embedded INQUIRY CDB */
  frame[0x1F4]=96;                        /* allocation length */
  flags_before=CAM_DIR_IN|CAM_DEV_QFRZDIS|CAM_PASS_ERR_RECOVER; /* ShellCore generic helper base flags + CAM_DIR_IN */
  *(uint32_t*)(frame+0x70)=flags_before;
  diag_printf("[SCSI] checkpoint: INQUIRY CCB prepared; flags=0x%08x\n",flags_before);
 dump_hex("SCSI INQUIRY request header",frame+0x50,0x30);
 dump_hex("SCSI INQUIRY request transfer",frame+0xD8,0x0C);
 dump_hex("SCSI INQUIRY request control and CDB",frame+0x1E0,0x16);
  errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame); saved=errno;
  diag_printf("[CAM] SCSI INQUIRY rc=%d errno=%d (%s)\n",rc,rc<0?saved:0,rc<0?strerror(saved):"none");
  scsi_status=*(uint32_t*)(frame+0x54);
  flags_after=*(uint32_t*)(frame+0x70);
  retry_count_after=*(uint32_t*)(frame+0x40);
  /* ccb_scsiio completion fields: sense_data +0xE4, sense_len +0x1E0,
   * cdb_len +0x1E1, scsi_status +0x1E4, sense_resid +0x1E5,
   * resid +0x1E8, embedded cdb_io +0x1F0. */
  sense_len=frame[0x1E0];
  scsi_status_byte=frame[0x1E4];
  sense_resid=frame[0x1E5];
  resid=*(uint32_t*)(frame+0x1E8);
  memcpy(sense_preview,frame+0xE4,sizeof(sense_preview));
  {
   char ccb_preview[97], cdb_actual_preview[97], data_preview[97];
   uint64_t data_addr=*(uint64_t*)(frame+0xd8);
   uint32_t cdb_len=*(uint8_t*)(frame+0x1E1);
   uint32_t dxfer_len=*(uint32_t*)(frame+0xe0);

   hex_preview(ccb_preview,sizeof(ccb_preview),frame+0x50,16);
   hex_preview(cdb_actual_preview,sizeof(cdb_actual_preview),frame+0x1F0,6);
   hex_preview(data_preview,sizeof(data_preview),data,32);
   diag_printf("INQUIRY ioctl_rc=%d errno=%d CAM_status=0x%08x masked=0x%02x%s\n",rc,rc<0?saved:0,scsi_status,scsi_status&0x3fU,((scsi_status&0x3fU)==0x2aU)?" (unassigned in SDK v0.50)":"");
   diag_printf("SCSI_status=0x%02x sense_len=%u sense_resid=%u resid=%u\n",scsi_status_byte,sense_len,sense_resid,resid);
   diag_printf("[SCSI] retry_count before=%u after=%u\n",retry_count_before,retry_count_after);
   dump_hex("SCSI sense data [0xE4..0xF5]",sense_preview,sizeof(sense_preview));
   diag_printf("embedded CDB@0x1F0 length=%u; data pointer=0x%llx length=%u; flags before=0x%08x after=0x%08x; CAM_PASS_ERR_RECOVER=%s CAM_DIS_AUTODISC=%s\n",
      cdb_len,(unsigned long long)data_addr,dxfer_len,flags_before,flags_after,
      (flags_before&CAM_PASS_ERR_RECOVER)?"set":"clear",
      (flags_after&0x02000000U)?"set":"clear");
   dump_hex("CCB status/header bytes [0x50..0x5f]",frame+0x50,0x10);
   dump_hex("CCB transfer fields [0xd8..0xe3]",frame+0xd8,0x0c);
   dump_hex("CCB sense/status/residual [0xe4..0xff]",frame+0xE4,0x1C);
   dump_hex("CCB sense length/status/residual [0x1e0..0x1eb]",frame+0x1E0,0x0C);
   dump_hex("CCB embedded CDB [0x1f0..0x1f5]",frame+0x1F0,6);
   dump_hex("ACTUAL EMBEDDED CDB",frame+0x1F0,6);
   dump_hex("INQUIRY response buffer",data,96);
   dump_hex("SCSI CCB retry_count response [0x40..0x43]",frame+0x40,4);
   dump_hex("SCSI INQUIRY response status",frame+0x50,0x30);
 dump_hex("SCSI INQUIRY response transfer",frame+0xD8,0x0C);
 dump_hex("SCSI INQUIRY response control and CDB",frame+0x1E0,0x16);
   (void)snprintf(detail,n,"CAM PASS: %s; ioctl=%d errno=%d; status@54=0x%08x; flags_before=0x%08x flags_after=0x%08x CAM_PASS_ERR_RECOVER=%s; CCB[50..5f]=%s; embeddedCDB@0x1F0 len=%u CDB=%s; DATAptr=0x%llx len=%u DATA[0..31]=%s",
      path,rc,rc<0?saved:0,scsi_status,flags_before,flags_after,
      (flags_before&CAM_PASS_ERR_RECOVER)?"set":"clear",ccb_preview,cdb_len,cdb_actual_preview,
      (unsigned long long)data_addr,dxfer_len,data_preview);
   {
    char sense_hex[64];
    size_t used;
    hex_preview(sense_hex,sizeof(sense_hex),sense_preview,sizeof(sense_preview));
    used=strlen(detail);
    if(used<n) (void)snprintf(detail+used,n-used,
      "; CAM_masked=0x%02x SCSI_status=0x%02x sense_len=%u sense_resid=%u resid=%u sense=%s",
      scsi_status&0x3fU,scsi_status_byte,sense_len,sense_resid,resid,sense_hex);
   }
  }
  if(rc<0 || (scsi_status&0x3fU)!=1U) {
   free(data);close(pass);free(frame);close(xpt);return -8;
  }
  if(data[0]==0 && data[4]==0 && data[8]==0) {
   size_t used=strlen(detail);
   if(used<n) (void)snprintf(detail+used,n-used,"; response appears all-zero; device identity not confirmed");
  } else {
   char vendor[9],product[17],revision[5];
   memcpy(vendor,data+8,8);vendor[8]=0;
   memcpy(product,data+16,16);product[16]=0;
   memcpy(revision,data+32,4);revision[4]=0;
   for(int i=0;i<8;i++) if(vendor[i]<32||vendor[i]>126) vendor[i]='.';
   for(int i=0;i<16;i++) if(product[i]<32||product[i]>126) product[i]='.';
   for(int i=0;i<4;i++) if(revision[i]<32||revision[i]>126) revision[i]='.';
   size_t used=strlen(detail);
   if(used<n) (void)snprintf(detail+used,n-used,"; INQUIRY peripheral=0x%02x vendor='%.8s' product='%.16s' revision='%.4s' response_len=96",data[0]&0x1fU,vendor,product,revision);
  }
  free(data);
 }
 close(pass);free(frame);close(xpt);return 0;
}

int main(void)
{
    uint64_t fw;
    uint8_t nonce[16] = {0};
    uint32_t driver = 0, status = UINT32_MAX;
    int e = 0, rc, log_rc;
    char cam_detail[1536] = {0};
    char notification[2048];
    char log_path[256] = {0};
    time_t started = time(NULL);

    log_rc = diag_log_open(log_path, sizeof(log_path));
    if (log_rc == 0) {
        diag_printf("============================================================\n");
        diag_printf("DDD Reader v1.1.9 — persistent diagnostic log\n");
        diag_printf("timestamp_unix=%lld pid=%ld\n",(long long)started,(long)getpid());
        diag_printf("log_path=%s\n",log_path);
        diag_printf("scope=READ_ONLY; no DDD registration, pairing writes, unpair, or firmware update\n");
    } else {
        int log_errno = errno;
        (void)snprintf(log_path,sizeof(log_path),"LOG_OPEN_FAILED errno=%d (%s)",log_errno,strerror(log_errno));
        diag_printf("[LOG] Could not create /data/ddd_drive/logs log: %s\n",log_path);
    }

    fw = (uint64_t)kernel_get_fw_version();
    diag_printf("[SYSTEM] firmware_code=0x%llx (observed SDK value; no hard-coded comparison)\n",
                (unsigned long long)fw);

    (void)snprintf(notification,sizeof(notification),
                   "DDD Reader v1.1.9 iniciado. Log: %s",log_path);
    notify_user(notification);

    diag_printf("[DDD] Query nonce command=0x%08x\n",(unsigned)DDD_GET_NONCE);
    rc = ddd_query(DDD_GET_NONCE, nonce, sizeof(nonce), &driver, &e);
    diag_printf("[DDD] Nonce result=%s ioctl=%d errno=%d driver=0x%08x\n",
                rc == 0 && driver == 0 ? "PASS" : "FAIL",rc,e,driver);
    dump_hex("DDD nonce (16 bytes)",nonce,sizeof(nonce));

    driver = 0;
    diag_printf("[DDD] Query pairing status command=0x%08x\n",(unsigned)DDD_GET_PAIRING_STATUS);
    rc = ddd_query(DDD_GET_PAIRING_STATUS, &status, sizeof(status), &driver, &e);
    if (rc == 0 && driver == 0)
        diag_printf("[DDD] Pairing status raw=%u name=%s\n",status,status_name(status));
    else
        diag_printf("[DDD] Pairing status FAIL ioctl=%d errno=%d driver=0x%08x raw_status=0x%08x\n",
                    rc,e,driver,status);
    dump_hex("DDD pairing status raw bytes",(const uint8_t *)&status,sizeof(status));

    diag_printf("[CAM] ===== CAM discovery start =====\n");
    rc = cam_discovery(cam_detail, sizeof(cam_detail));
    diag_printf("[CAM] discovery_rc=%d detail=%s\n",rc,cam_detail);
    diag_printf("[RESULT] DDD status=%u (%s); CAM_rc=%d. Device pairing state was not modified.\n",
                status,status_name(status),rc);

    (void)snprintf(notification,sizeof(notification),
                   "DDD Reader v1.1.9 concluído. Status=%u (%s). CAM rc=%d. Log: %s",
                   status,status_name(status),rc,log_path);
    notify_user(notification);

    diag_printf("log_complete=1\n");
    diag_printf("============================================================\n");
    diag_log_close();
    return (rc == 0) ? 0 : 1;
}
