#define _POSIX_C_SOURCE 200112L

/*
 * DDD Reader v1.1.3 — CAM/CCB raw diagnostics and read-only SCSI INQUIRY for PS5 FW 13.40.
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
#include <ps5/kernel.h>
typedef struct { char reserved[45]; char message[3075]; } notify_request_t;
extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
static void notify_user(const char *message) { notify_request_t req; memset(&req, 0, sizeof(req)); (void)snprintf(req.message, sizeof(req.message), "%s", message); (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0); }

#define DDD_GET_NONCE          0xC0284401UL
#define DDD_GET_PAIRING_STATUS 0xC0284406UL
#define CAMIOCOMMAND           0xC4E01902UL
#define CAM_CCB_SIZE           0x4E0
#define CAM_DIR_IN              0x00000040U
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

    fd = open("/dev/ddd", O_RDWR);
    if (fd < 0) { *sys_errno = errno; return -1; }
    errno = 0;
    rc = ioctl(fd, cmd, &a);
    *sys_errno = rc < 0 ? errno : 0;
    *driver_result = a.driver_result;
    close(fd);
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
    printf("%s (%zu bytes):", label, n);
    for (i = 0; i < n; ++i) {
        if ((i % 16U) == 0U) printf("\n  %04zx:", i);
        printf(" %02x", p[i]);
    }
    printf("\n");
}
static uint64_t swap_u32_halves(uint64_t value)
{
 return (value << 32) | (value >> 32);
}

static int cam_discovery(char *detail, size_t n) {
 int xpt=open("/dev/xpt0",O_RDWR), pass=-1, rc, saved;
 uint8_t *frame=NULL; char name[17]={0}, path[64]; uint32_t unit,gdevlist_status,gdevlist_ccb_status, ccb_status, device_type_status; uint64_t path_tuple_60, path_tuple_68;
 if(xpt<0){snprintf(detail,n,"open /dev/xpt0: errno=%d (%s)",errno,strerror(errno));return -1;}
 if(posix_memalign((void**)&frame,32,CAM_FRAME_SIZE)!=0){close(xpt);snprintf(detail,n,"frame allocation failed");return -1;}
 memset(frame,0,CAM_FRAME_SIZE);
 *(uint32_t*)(frame+0x50)=3;
 memcpy(frame+0xC8,"cd",3);
 *(uint32_t*)(frame+0xD8)=0;
 errno=0; rc=ioctl(xpt,CAMGETPASSTHRU,frame);
 if(rc<0){saved=errno;snprintf(detail,n,"CAMGETPASSTHRU errno=%d (%s)",saved,strerror(saved));free(frame);close(xpt);return -2;}
 gdevlist_ccb_status=*(uint32_t*)(frame+0x54);
 gdevlist_status=*(uint32_t*)(frame+0xE4);
 memcpy(name,frame+0xC8,16); unit=*(uint32_t*)(frame+0xD8);
 if ((gdevlist_ccb_status & 0x3fU) != 1U || gdevlist_status == 3U || !name[0]) {
  snprintf(detail,n,"CAMGETPASSTHRU rejected: ioctl rc=0; CCB status@0x54=0x%08x; GDEVLIST status@0xE4=%u; name='%s' unit=%u",
           gdevlist_ccb_status,gdevlist_status,name,unit);
  free(frame);close(xpt);return -3;
 }
 snprintf(path,sizeof(path),"/dev/%.16s%u",name,unit);
 pass=open(path,O_RDWR);
 if(pass<0){saved=errno;snprintf(detail,n,"discovered %s; open errno=%d (%s)",path,saved,strerror(saved));free(frame);close(xpt);return -4;}
 memset(frame,0,CAM_FRAME_SIZE); *(uint32_t*)(frame+0x50)=4;
 errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame);
 if(rc<0){saved=errno;snprintf(detail,n,"Path Inquiry on %s failed: errno=%d (%s)",path,saved,strerror(saved));close(pass);free(frame);close(xpt);return -5;}
 ccb_status=*(uint32_t*)(frame+0x54);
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
 errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame);
 if(rc<0){saved=errno;snprintf(detail,n,"CAM PASS: %s; Path Inquiry CCB=0x%08x; Get Device Type ioctl failed: errno=%d (%s)",path,ccb_status,saved,strerror(saved));close(pass);free(frame);close(xpt);return -6;}
 device_type_status=*(uint32_t*)(frame+0x54);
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
 /* SCSI INQUIRY is a device-to-host transfer: CAM_DIR_IN (0x40).
  * ShellCore's certificate-read helper is a separate reference; do not
  * copy its direction flag into this request without matching semantics. */
 {
  uint8_t *data=(uint8_t*)NULL;
  uint32_t scsi_status, flags_before, flags_after, resid;
  uint8_t scsi_status_byte, sense_len, sense_resid;
  uint8_t sense_preview[18];
  if(posix_memalign((void**)&data,32,96)!=0) {
   snprintf(detail,n,"SCSI INQUIRY data buffer allocation failed");
   close(pass);free(frame);close(xpt);return -7;
  }
  memset(data,0,96);
  /* CAM v0x19 ccb_scsiio layout from PS5 Payload SDK v0.50:
   * ccb_scsiio offsets from SDK v0.50: sense_data=0xE4, sense_len=0x1E0,
   * cdb_len=0x1E1, scsi_status=0x1E4, sense_resid=0x1E5,
   * resid=0x1E8, embedded cdb_io=0x1F0. Do not set CAM_CDB_POINTER. */
  memset(frame,0,CAM_FRAME_SIZE);
  /* FUN_00a8e770 also obtains a fresh CCB through FUN_0159b240.
   * That allocator restores the same saved CAM path tuple before
   * submitting XPT_SCSI_IO. Preserve the tuple here as well; otherwise
   * this memset would discard the selected path/target/LUN. */
  *(uint64_t*)(frame+0x60)=swap_u32_halves(path_tuple_60);
  *(uint64_t*)(frame+0x68)=path_tuple_68;
  *(uint32_t*)(frame+0x50)=0x901;          /* XPT_SCSI_IO */
  *(uint32_t*)(frame+0xB0)=10000;          /* 10 s, ShellCore value */
  *(uint64_t*)(frame+0xD8)=(uint64_t)(uintptr_t)data;
  *(uint32_t*)(frame+0xE0)=96;
  *(uint8_t*)(frame+0x1E0)=18;              /* request SSD_MIN_SIZE autosense */
  *(uint8_t*)(frame+0x1E1)=6;              /* ccb_scsiio.cdb_len */
  frame[0x1F0]=0x12;                      /* embedded INQUIRY CDB */
  frame[0x1F4]=96;                        /* allocation length */
  flags_before=CAM_DIR_IN|CAM_DEV_QFRZDIS; /* no error-recovery retries requested */
  *(uint32_t*)(frame+0x70)=flags_before;
  errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame); saved=errno;
  scsi_status=*(uint32_t*)(frame+0x54);
  flags_after=*(uint32_t*)(frame+0x70);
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
   printf("INQUIRY ioctl_rc=%d errno=%d CAM_status=0x%08x masked=0x%02x%s\n",rc,rc<0?saved:0,scsi_status,scsi_status&0x3fU,((scsi_status&0x3fU)==0x2aU)?" (unassigned in SDK v0.50)":"");
   printf("SCSI_status=0x%02x sense_len=%u sense_resid=%u resid=%u\n",scsi_status_byte,sense_len,sense_resid,resid);
   dump_hex("SCSI sense data [0xE4..0xF5]",sense_preview,sizeof(sense_preview));
   printf("embedded CDB@0x1F0 length=%u; data pointer=0x%llx length=%u; flags before=0x%08x after=0x%08x; CAM_DIS_AUTODISC=%s\n",
      cdb_len,(unsigned long long)data_addr,dxfer_len,flags_before,flags_after,
      (flags_after&0x02000000U)?"set":"clear");
   dump_hex("CCB status/header bytes [0x50..0x5f]",frame+0x50,0x10);
   dump_hex("CCB transfer fields [0xd8..0xe3]",frame+0xd8,0x0c);
   dump_hex("CCB sense/status/residual [0xe4..0xff]",frame+0xE4,0x1C);
   dump_hex("CCB sense length/status/residual [0x1e0..0x1eb]",frame+0x1E0,0x0C);
   dump_hex("CCB embedded CDB [0x1f0..0x1f5]",frame+0x1F0,6);
   dump_hex("ACTUAL EMBEDDED CDB",frame+0x1F0,6);
   dump_hex("INQUIRY response buffer",data,96);
   (void)snprintf(detail,n,"CAM PASS: %s; ioctl=%d errno=%d; status@54=0x%08x; flags_before=0x%08x flags_after=0x%08x; CCB[50..5f]=%s; embeddedCDB@0x1F0 len=%u CDB=%s; DATAptr=0x%llx len=%u DATA[0..31]=%s",
      path,rc,rc<0?saved:0,scsi_status,flags_before,flags_after,ccb_preview,cdb_len,cdb_actual_preview,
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
    uint64_t fw = (uint64_t)kernel_get_fw_version();
    uint8_t nonce[16] = {0};
    uint32_t driver = 0, status = UINT32_MAX;
    int e = 0, rc;
    char cam_detail[1536] = {0};
    char notification[2048];

    notify_user("DDD Reader v1.1.3 iniciado: teste SCSI INQUIRY somente leitura.");
    printf("DDD Reader v1.1.3 — CAM + SCSI INQUIRY\n");
    printf("Mode: READ-ONLY diagnostic; no drive registration or pairing state changes.\n");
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

    rc = cam_discovery(cam_detail, sizeof(cam_detail));
    printf("CAM discovery: %s\n", cam_detail);
    printf("RESULT: CAM diagnostic completed; check CAM details to confirm whether SCSI INQUIRY was submitted; physical disc reading is not yet verified; no pairing state changed.\n");
    (void)snprintf(notification, sizeof(notification), "DDD Reader v1.1.3 concluído. Status=%u (%s). CAM: %s", status, status_name(status), cam_detail);
    notify_user(notification);
    return (rc == 0) ? 0 : 1;
}
