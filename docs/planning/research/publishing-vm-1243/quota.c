/* Disposable FFS quota mechanics probe; no production data. */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <ufs/ufs/quota.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define MEMBER 20001
#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)
static void child(const char *root) {
    gid_t g=MEMBER;
    char bytes[4096] = {0};
    int fd, refused=0;
    CHECK(chroot(root)==0 && chdir("/")==0);
    closefrom(3);
    CHECK(setgroups(1,&g)==0);
    CHECK(setresgid(g,g,g)==0);
    CHECK(setresuid(MEMBER,MEMBER,MEMBER)==0);
    CHECK(unveil("/site","rwc")==0 && unveil(NULL,NULL)==0);
    CHECK(pledge("stdio rpath wpath cpath",NULL)==0);
    fd=open("/site/stage",O_WRONLY|O_CREAT|O_EXCL,0600);
    CHECK(fd>=0);
    for (int i=0;i<256;i++) {
        ssize_t n=write(fd,bytes,sizeof(bytes));
        if (n<0) { CHECK(errno==EDQUOT); refused=1; break; }
    }
    CHECK(refused);
    CHECK(close(fd)==0);
    _exit(0);
}
int main(int argc,char **argv) {
    struct dqblk q={0}, before={0}, after={0};
    char path[1024], bytes[4]={0};
    int fd, status; pid_t pid;
    CHECK(argc==2 && getuid()==0);
    CHECK(snprintf(path,sizeof(path),"%s/quota.user",argv[1])<(int)sizeof(path));
    CHECK((fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600))>=0);
    CHECK(close(fd)==0);
    CHECK(quotactl(argv[1],QCMD(Q_QUOTAON,USRQUOTA),0,path)==0);
    q.dqb_bhardlimit=128; q.dqb_ihardlimit=128;
    CHECK(quotactl(argv[1],QCMD(Q_SETQUOTA,USRQUOTA),MEMBER,(char *)&q)==0);
    snprintf(path,sizeof(path),"%s/site",argv[1]);
    CHECK(mkdir(path,0700)==0);
    CHECK(chown(path,MEMBER,MEMBER)==0);
    snprintf(path,sizeof(path),"%s/site/old",argv[1]);
    CHECK((fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600))>=0);
    CHECK(write(fd,"old",3)==3 && fchown(fd,MEMBER,MEMBER)==0 && close(fd)==0);
    CHECK(quotactl(argv[1],QCMD(Q_GETQUOTA,USRQUOTA),MEMBER,(char *)&before)==0);
    CHECK((pid=fork())>=0);
    if (!pid) child(argv[1]);
    CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    CHECK(quotactl(argv[1],QCMD(Q_GETQUOTA,USRQUOTA),MEMBER,(char *)&after)==0);
    CHECK(after.dqb_curblocks>before.dqb_curblocks && after.dqb_curinodes==before.dqb_curinodes+1);
    printf("PASS EDQUOT; blocks %u -> %u; inodes %u -> %u\n",before.dqb_curblocks,after.dqb_curblocks,before.dqb_curinodes,after.dqb_curinodes);
    CHECK((fd=open(path,O_RDONLY))>=0 && read(fd,bytes,3)==3 && !strcmp(bytes,"old") && close(fd)==0);
    puts("PASS previous public content intact");
    snprintf(path,sizeof(path),"%s/site/stage",argv[1]);
    CHECK(unlink(path)==0);
    CHECK(quotactl(argv[1],QCMD(Q_GETQUOTA,USRQUOTA),MEMBER,(char *)&after)==0);
    CHECK(after.dqb_curblocks==before.dqb_curblocks && after.dqb_curinodes==before.dqb_curinodes);
    puts("PASS staging cleanup restores quota usage");
    CHECK(quotactl(argv[1],QCMD(Q_QUOTAOFF,USRQUOTA),0,NULL)==0);
    return 0;
}
