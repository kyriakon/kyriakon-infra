/* Fixed grant admission experiment. All values and paths are fixtures. */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sha2.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define ROOT "/publishing-auth-fixture"
#define REFUSE do { _exit(77); } while (0)
static FILE *trusted(const char *path) {
    struct stat st;
    int fd=open(path,O_RDONLY|O_NOFOLLOW);
    if(fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) ||
       st.st_uid!=0 || (st.st_mode&022)) REFUSE;
    FILE *f=fdopen(fd,"r");
    if(!f) REFUSE;
    return f;
}
int main(int argc,char **argv) {
    (void)argv;
    char header[71], digest[65], expected[65], valid, scope;
    char ga,gs,mode,life,ca,cs;
    long long expiry;
    gid_t g=20001;
    int fd, lock;
    size_t got=0;
    if(argc!=1 || getuid()!=0) REFUSE;
    alarm(3);
    while(got!=sizeof(header)) {
        ssize_t n=read(0,header+got,sizeof(header)-got);
        if(n<=0) REFUSE;
        got+=(size_t)n;
    }
    for(size_t i=0;i!=64;i++) {
        if(!strchr("0123456789abcdef",header[i]) || !header[i]) REFUSE;
    }
    if(header[64]!='\n' || header[65]!='W' ||
       header[66]!='\n' || header[68]!='\n' ||
       header[70]!='\n') REFUSE;
    lock=open(ROOT "/guard",O_RDONLY|O_NOFOLLOW);
    if(lock<3 || flock(lock,LOCK_SH)) REFUSE;
    FILE *f=trusted(ROOT "/grant");
    if(fscanf(f,"%64s %c %c %c %c %c %lld",
        expected,&valid,&scope,&ga,&gs,&mode,&expiry)!=7) REFUSE;
    fclose(f);
    f=trusted(ROOT "/state");
    if(fscanf(f,"%c %c %c",&life,&ca,&cs)!=3) REFUSE;
    fclose(f);
    SHA256Data((unsigned char *)header,64,digest);
    if(strlen(expected)!=64 || timingsafe_bcmp(expected,digest,64) ||
       valid!='Y' || scope!='W' ||
       (life!='A' && life!='C') || ga!=ca || gs!=cs ||
       header[67]!=ca || header[69]!=cs) REFUSE;
    if(mode=='N') { if(expiry!=0) REFUSE; }
    else if(mode=='T') { if(expiry<=0 || expiry<=time(NULL)) REFUSE; }
    else REFUSE;
    explicit_bzero(header,sizeof(header));
    explicit_bzero(digest,sizeof(digest));
    if(chroot(ROOT "/jail") || chdir("/")) REFUSE;
    if(lock!=3) { if(dup2(lock,3)!=3) REFUSE; }
    closefrom(4);
    if(setgroups(1,&g) || setresgid(g,g,g) ||
       setresuid(20001,20001,20001)) REFUSE;
    if(unveil("/www","rwc") || unveil(NULL,NULL) ||
       pledge("stdio rpath wpath cpath",NULL)) REFUSE;
    char go;
    if(write(1,"admitted\n",9)!=9) REFUSE;
    if(read(0,&go,1)!=1 || go!='g') REFUSE;
    fd=open("/www/stage",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0 || write(fd,"accepted",8)!=8 || fsync(fd) || close(fd) ||
       rename("/www/stage","/www/page")) REFUSE;
    return 0;
}
