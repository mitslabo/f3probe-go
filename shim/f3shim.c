// LD_PRELOAD partial-backup shim for upstream f3probe --destructive.
// Before the first write to each 512B block of the target device,
// appends {uint64 offset, uint8 data[512]} to the backup file.
// Env: F3SHIM_DEVICE=/dev/usb2 F3SHIM_BACKUP=/path/backup.bin
//      F3SHIM_BLOCKS=122019840
typedef unsigned long size_t;
typedef long ssize_t;
typedef long off_t;
#define NULL ((void*)0)
#define RTLD_NEXT ((void*)-1)
extern void *dlsym(void *, const char *);
extern char *getenv(const char *);
extern long syscall(long, ...);
extern int strcmp(const char *, const char *);
extern unsigned long strlen(const char *);
extern void *memset(void *, int, size_t);
extern void *memcpy(void *, const void *, size_t);

#define SYS_read 63
#define SYS_write 64
#define SYS_openat 56
#define SYS_close 57
#define SYS_lseek 62
#define SYS_pread64 67
#define SYS_mmap 222
#define AT_FDCWD (-100)
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_WRONLY 1
#define SEEK_CUR 1

static int target_fd = -1;
static int backup_fd = -1;
static unsigned char *bitmap = NULL;
static unsigned long nblocks = 0;
static int in_shim = 0;
static char device_path[256];

static long sys6(long n,long a,long b,long c,long d,long e,long f){
  return syscall(n,a,b,c,d,e,f);
}
static unsigned long atoul(const char *s){unsigned long v=0;while(*s>='0'&&*s<='9'){v=v*10+(*s-'0');s++;}return v;}

__attribute__((constructor)) static void init_shim(void){
  const char *dev = getenv("F3SHIM_DEVICE");
  const char *bak = getenv("F3SHIM_BACKUP");
  const char *nb = getenv("F3SHIM_BLOCKS");
  if(!dev||!bak||!nb) return;
  unsigned long l = strlen(dev); if(l>255) l=255;
  memcpy(device_path, dev, l); device_path[l]=0;
  nblocks = atoul(nb);
  unsigned long bm = (nblocks+7)/8;
  bitmap = (unsigned char*)sys6(SYS_mmap,0,bm,3,0x22,-1,0); // RW, PRIVATE|ANON
  if((long)bitmap < 0 && (long)bitmap > -4096) bitmap = NULL;
  backup_fd = (int)sys6(SYS_openat,AT_FDCWD,(long)bak,O_WRONLY|O_CREAT|O_TRUNC,0600,0,0);
}

static void backup_range(off_t offset, size_t len){
  if(backup_fd<0||!bitmap||in_shim) return;
  in_shim=1;
  unsigned long first = (unsigned long)offset/512;
  unsigned long last = (unsigned long)(offset+len-1)/512;
  for(unsigned long b=first;b<=last && b<nblocks;b++){
    if(bitmap[b/8] & (1<<(b%8))) continue;
    bitmap[b/8] |= (1<<(b%8));
    unsigned char rec[8+512];
    unsigned long off=b*512;
    memcpy(rec,&off,8);
    long r=sys6(SYS_pread64,target_fd,(long)(rec+8),512,(long)off,0,0);
    if(r<512) memset(rec+8+(r>0?r:0),0,512-(r>0?r:0));
    long done=0;
    while(done<520){ long w=sys6(SYS_write,backup_fd,(long)(rec+done),520-done,0,0,0); if(w<=0) break; done+=w; }
  }
  in_shim=0;
}

typedef ssize_t (*write_fn)(int,const void*,size_t);
typedef ssize_t (*pwrite_fn)(int,const void*,size_t,off_t);
typedef int (*open_fn)(const char*,int,...);
typedef int (*openat_fn)(int,const char*,int,...);

int open(const char *path,int flags,...){
  // mode arg only with O_CREAT; pass 0600 harmlessly via openat
  openat_fn real_openat=(openat_fn)dlsym(RTLD_NEXT,"openat");
  int fd=real_openat(AT_FDCWD,path,flags,0600);
  if(fd>=0 && device_path[0] && strcmp(path,device_path)==0) target_fd=fd;
  return fd;
}
int open64(const char *path,int flags,...){
  openat_fn real_openat=(openat_fn)dlsym(RTLD_NEXT,"openat");
  int fd=real_openat(AT_FDCWD,path,flags,0600);
  if(fd>=0 && device_path[0] && strcmp(path,device_path)==0) target_fd=fd;
  return fd;
}
int openat(int dirfd,const char *path,int flags,...){
  openat_fn real_openat=(openat_fn)dlsym(RTLD_NEXT,"openat");
  int fd=real_openat(dirfd,path,flags,0600);
  if(fd>=0 && device_path[0] && strcmp(path,device_path)==0) target_fd=fd;
  return fd;
}
ssize_t write(int fd,const void *buf,size_t len){
  write_fn real_write=(write_fn)dlsym(RTLD_NEXT,"write");
  if(fd==target_fd && len>0){
    off_t off=(off_t)sys6(SYS_lseek,fd,0,SEEK_CUR,0,0,0);
    if(off>=0) backup_range(off,len);
  }
  return real_write(fd,buf,len);
}
ssize_t pwrite(int fd,const void *buf,size_t len,off_t off){
  pwrite_fn real_pwrite=(pwrite_fn)dlsym(RTLD_NEXT,"pwrite");
  if(fd==target_fd && len>0 && off>=0) backup_range(off,len);
  return real_pwrite(fd,buf,len,off);
}
ssize_t pwrite64(int fd,const void *buf,size_t len,off_t off){
  pwrite_fn real_pwrite=(pwrite_fn)dlsym(RTLD_NEXT,"pwrite64");
  if(fd==target_fd && len>0 && off>=0) backup_range(off,len);
  return real_pwrite(fd,buf,len,off);
}
