/* Disposable Git filesystem quota setup and observation. */
#include <sys/types.h>
#include <ufs/ufs/quota.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define UID 20001
#define CHECK(x) do { if(!(x)) { perror(#x); exit(1); } } while(0)
int main(int argc,char **argv) {
    struct dqblk q={0};
    char path[1024];
    CHECK(argc==3 && getuid()==0);
    if(strcmp(argv[2],"init")==0) {
        CHECK(snprintf(path,sizeof(path),"%s/quota.user",argv[1])<(int)sizeof(path));
        int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
        CHECK(fd>=0 && close(fd)==0);
        CHECK(quotactl(argv[1],QCMD(Q_QUOTAON,USRQUOTA),0,path)==0);
        q.dqb_bhardlimit=256;
        q.dqb_ihardlimit=128;
        CHECK(quotactl(argv[1],QCMD(Q_SETQUOTA,USRQUOTA),UID,(char *)&q)==0);
    }
    CHECK(quotactl(argv[1],QCMD(Q_GETQUOTA,USRQUOTA),UID,(char *)&q)==0);
    if(strcmp(argv[2],"inode")==0) {
        q.dqb_ihardlimit=q.dqb_curinodes+4;
        CHECK(quotactl(argv[1],QCMD(Q_SETQUOTA,USRQUOTA),UID,(char *)&q)==0);
        CHECK(quotactl(argv[1],QCMD(Q_GETQUOTA,USRQUOTA),UID,(char *)&q)==0);
    }
    printf("%u %u %u %u\n",q.dqb_curblocks,q.dqb_curinodes,q.dqb_bhardlimit,q.dqb_ihardlimit);
    return 0;
}
