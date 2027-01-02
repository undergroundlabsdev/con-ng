// SPDX-License-Identifier: GPL-2.0-only
/* What the kernel says when somebody tries to change a volume it protects (ubi.protect). */
#include <unistd.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <mtd/ubi-user.h>
int main(void){ int ids[]={0,1,2,4,5}; char p[40]; for(int i=0;i<5;i++){ int v=ids[i]; snprintf(p,40,"/dev/ubi0_%d",v); int fd=open(p,O_RDWR); int64_t n=0;
 int32_t l=0; struct ubi_leb_change_req q={.lnum=0,.bytes=8192,.dtype=3};
 int a=ioctl(fd,UBI_IOCVOLUP,&n)?errno:0; int b=ioctl(fd,UBI_IOCEBUNMAP,&l)?errno:0; int c=ioctl(fd,UBI_IOCEBER,&l)?errno:0; char z[8192]; memset(z,1,8192);
 int d=ioctl(fd,UBI_IOCEBCH,&q)?errno:(write(fd,z,8192)==8192?0:errno); close(fd);
 int u=open("/dev/ubi0",O_RDONLY); int32_t x=v; struct ubi_rsvol_req r={.bytes=2080768,.vol_id=v}; int f=ioctl(u,UBI_IOCRSVOL,&r)?errno:0; int e=ioctl(u,UBI_IOCRMVOL,&x)?errno:0; close(u);
 printf("GUARD volume %d: update %d unmap %d erase %d change %d resize %d remove %d (30 = read-only)\n",v,a,b,c,d,f,e);} return 0; }
