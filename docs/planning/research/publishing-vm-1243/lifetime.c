/* Fixture: persistent fail-closed reservations, not production recovery. */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define OK(x) do { if(!(x)) { perror(#x); exit(78); } } while(0)
static const char *slots[]={"slot0","slot1"};
static void gate(int d) {
    int fd=openat(d,"gate",O_RDONLY|O_NOFOLLOW);
    OK(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)==0);
}
static int record(int d,int i) {
    int fd=openat(d,slots[i],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0 && errno==ENOENT) return 0;
    struct stat s;
    char b[3];
    OK(fd>=0 && fstat(fd,&s)==0 && S_ISREG(s.st_mode));
    OK(s.st_uid==0 && !(s.st_mode&022));
    OK(read(fd,b,sizeof(b))==2 && b[1]=='\n');
    OK(b[0]>='a' && b[0]<='c');
    OK(close(fd)==0);
    return b[0];
}
int main(int argc,char **argv) {
    OK(argc==4 && getuid()==0);
    char site=argv[2][0];
    const char *mode=argv[3];
    OK(strlen(argv[2])==1 && site>='a' && site<='c');
    int d=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    OK(d>=0);
    gate(d);
    int slot=-1;
    for(int i=0;i<2;i++) {
        int owner=record(d,i);
        if(owner==site) { puts("BUSY site reservation"); return 75; }
        if(!owner && slot<0) slot=i;
    }
    if(!strcmp(mode,"lifecycle")) { puts("PASS lifecycle admitted"); return 0; }
    if(slot<0) { puts("BUSY global reservation"); return 75; }
    int fd=openat(d,slots[slot],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    char b[]={site,'\n'};
    OK(fd>=0 && write(fd,b,2)==2 && fsync(fd)==0 && close(fd)==0);
    OK(fsync(d)==0);
    /* Record exists before any untrusted process is launched. */
    if(!strcmp(mode,"before")) { kill(getpid(),SIGKILL); abort(); }
    pid_t p=fork();
    OK(p>=0);
    if(!p) {
        closefrom(3);
        gid_t g=20001+(site-'a');
        OK(setgroups(1,&g)==0 && setresgid(g,g,g)==0);
        OK(setresuid(g,g,g)==0);
        OK(pledge("stdio",NULL)==0);
        alarm(8);
        printf("WORKER %d\n",getpid());
        fflush(stdout);
        if(!strcmp(mode,"hold")) {
            char c;
            OK(read(0,&c,1)==1);
        } else OK(!strcmp(mode,"normal"));
        _exit(0);
    }
    /* Release short global gate, retaining the root-owned reservation. */
    closefrom(3);
    int status;
    OK(waitpid(p,&status,0)==p);
    OK(WIFEXITED(status) && WEXITSTATUS(status)==0);
    d=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    OK(d>=0);
    gate(d);
    OK(record(d,slot)==site);
    OK(unlinkat(d,slots[slot],0)==0 && fsync(d)==0);
    puts("PASS reservation cleared after worker exit");
    return 0;
}
