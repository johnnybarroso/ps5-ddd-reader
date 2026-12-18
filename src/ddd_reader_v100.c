#define _POSIX_C_SOURCE 200112L

/*
 * DDD Reader v1.0.9 — read-only CAM Path Inquiry diagnostics for PS5 FW 13.40.
 *
 * Performs only:
 *   - firmware identification;
 *   - read-only DDD nonce and pairing-status queries;
 *   - CAM passthrough discovery, Path Inquiry, and Get Device Type.
 *
 * Does NOT submit a registration request, contact Sony, validate a pairing
 * response, modify pairing state, delete/unpair, alter credentials, or update
 * firmware. No certificate or SCSI data command is issued.
 *
 * CAM ioctl envelope offsets are mapped from ShellCore stack layout.
 * CAMGETPASSTHRU and CAMIOCOMMAND use distinct response layouts. CAMIOCOMMAND CCB completion is read at +0x54. No SCSI data command is sent.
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
#define CAMIOCOMMAND 0xC4E01902UL
#define CAM_FRAME_SIZE 0x4E0
static int cam_discovery(char *detail, size_t n) {
 int xpt=open("/dev/xpt0",O_RDWR), pass=-1, rc, saved;
 uint8_t *frame=NULL; char name[17]={0}, path[64]; uint32_t unit,status, ccb_status, device_type_status; uint64_t path_field0, path_field1;
 if(xpt<0){snprintf(detail,n,"open /dev/xpt0: errno=%d (%s)",errno,strerror(errno));return -1;}
 if(posix_memalign((void**)&frame,32,CAM_FRAME_SIZE)!=0){close(xpt);snprintf(detail,n,"frame allocation failed");return -1;}
 memset(frame,0,CAM_FRAME_SIZE);
 *(uint32_t*)(frame+0x50)=3;
 memcpy(frame+0xC8,"cd",3);
 *(uint32_t*)(frame+0xD8)=0;
 errno=0; rc=ioctl(xpt,CAMGETPASSTHRU,frame);
 if(rc<0){saved=errno;snprintf(detail,n,"CAMGETPASSTHRU errno=%d (%s)",saved,strerror(saved));free(frame);close(xpt);return -2;}
 status=*(uint32_t*)(frame+0xE4); memcpy(name,frame+0xC8,16); unit=*(uint32_t*)(frame+0xD8);
 if(status==3||!name[0]){snprintf(detail,n,"no passthrough: status=%u name='%s' unit=%u",status,name,unit);free(frame);close(xpt);return -3;}
 snprintf(path,sizeof(path),"/dev/%.16s%u",name,unit);
 pass=open(path,O_RDWR);
 if(pass<0){saved=errno;snprintf(detail,n,"discovered %s; open errno=%d (%s)",path,saved,strerror(saved));free(frame);close(xpt);return -4;}
 memset(frame,0,CAM_FRAME_SIZE); *(uint32_t*)(frame+0x50)=4;
 errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame);
 if(rc<0){saved=errno;snprintf(detail,n,"Path Inquiry on %s failed: errno=%d (%s)",path,saved,strerror(saved));close(pass);free(frame);close(xpt);return -5;}
 ccb_status=*(uint32_t*)(frame+0x54); path_field0=*(uint64_t*)(frame+0x114); path_field1=*(uint64_t*)(frame+0x124);
 if ((ccb_status & 0x3fU) != 1U) {
  snprintf(detail,n,"CAM PASS: %s; Path Inquiry ioctl accepted; CCB status@0x54=0x%08x; PI data@0x114=0x%016llx @0x124=0x%016llx; Get Device Type skipped (Path Inquiry not CAM_REQ_CMP)",path,ccb_status,(unsigned long long)path_field0,(unsigned long long)path_field1);
  close(pass);free(frame);close(xpt);return 0;
 }
 /* ShellCore submits a second read-only CCB with function code 2 (Get Device Type).
  * The returned fields below map to its stack locals in FUN_0159bb10. */
 memset(frame,0,CAM_FRAME_SIZE); *(uint32_t*)(frame+0x50)=2;
 errno=0; rc=ioctl(pass,CAMIOCOMMAND,frame);
 if(rc<0){saved=errno;snprintf(detail,n,"CAM PASS: %s; Path Inquiry CCB=0x%08x; Get Device Type ioctl failed: errno=%d (%s)",path,ccb_status,saved,strerror(saved));close(pass);free(frame);close(xpt);return -6;}
 device_type_status=*(uint32_t*)(frame+0x54);
 {
  uint8_t *p=frame+0xC4; char raw[217]; size_t i; unsigned peripheral_type;
  for(i=0;i<72;i++) (void)snprintf(raw+i*3,4,"%02x ",p[i]);
  raw[sizeof(raw)-1]='\0';
  peripheral_type=(unsigned)(p[8]&0x1fU);
  snprintf(detail,n,"CAM PASS: %s; PI CCB=0x%08x; Get Device Type ioctl accepted; CCB=0x%08x; raw@0xC4=0x%02x; peripheral_type@0xCC=0x%02x; response[0xC4..0x10B]=%s",path,ccb_status,device_type_status,(unsigned)p[0],peripheral_type,raw);
 }
 close(pass);free(frame);close(xpt);return 0;
}

int main(void)
{
    uint64_t fw = (uint64_t)kernel_get_fw_version();
    uint8_t nonce[16] = {0};
    uint32_t driver = 0, status = UINT32_MAX;
    int e = 0, rc;
    char cam_detail[512] = {0};
    char notification[1024];

    notify_user("DDD Reader v1.0.9 iniciado: diagnóstico CAM somente leitura.");
    printf("DDD Reader v1.0.9 — CAM PATH INQUIRY\n");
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
    printf("RESULT: diagnostics only; no registration or pairing state changed.\n");
    (void)snprintf(notification, sizeof(notification), "DDD Reader v1.0.9 concluído. Status=%u (%s). CAM: %s", status, status_name(status), cam_detail);
    notify_user(notification);
    return (rc == 0) ? 0 : 1;
}
