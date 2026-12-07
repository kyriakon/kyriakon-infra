/* Isolated resource and admission probe; never install. */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define OK(x) do { if (!(x)) { perror(#x); exit(78); } } while (0)
static void limit(int name, rlim_t n) {
    struct rlimit r={n,n};
    OK(setrlimit(name,&r)==0);
}
static int lockfile(int root,const char *name) {
    int fd=openat(root,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    struct stat s;
    OK(fd>=0 && fstat(fd,&s)==0 && S_ISREG(s.st_mode));
    OK(s.st_uid==0 && !(s.st_mode&022));
    if(flock(fd,LOCK_EX|LOCK_NB)==0) return fd;
    OK(errno==EWOULDBLOCK);
    OK(close(fd)==0);
    return -1;
}
static void worker(uid_t uid,const char *mode,int jail) {
    OK(setpgid(0,0)==0);
    OK(fchdir(jail)==0 && chroot(".")==0 && chdir("/")==0);
    closefrom(3);
    limit(RLIMIT_CORE,0);
    limit(RLIMIT_DATA,16*1024*1024);
    limit(RLIMIT_NOFILE,16);
    limit(RLIMIT_NPROC,4);
    limit(RLIMIT_CPU,2);
    gid_t group=uid;
    OK(setgroups(1,&group)==0);
    OK(setresgid(group,group,group)==0);
    OK(setresuid(uid,uid,uid)==0);
    struct rlimit raise={17,17};
    OK(setrlimit(RLIMIT_NOFILE,&raise)==-1 && errno==EPERM);
    OK(unveil("/", "r")==0 && unveil(NULL,NULL)==0);
    OK(pledge("stdio rpath proc",NULL)==0);
    if(!strcmp(mode,"memory")) {
        void *p=mmap(NULL,64*1024*1024,PROT_READ|PROT_WRITE,
            MAP_ANON|MAP_PRIVATE,-1,0);
        OK(p==MAP_FAILED && errno==ENOMEM);
        puts("PASS DATA anonymous allocation refused");
    } else if(!strcmp(mode,"fds")) {
        int n=0;
        while(dup(0)>=0) n++;
        OK(errno==EMFILE && n==13);
        puts("PASS NOFILE exhausted at 16");
    } else if(!strcmp(mode,"proc")) {
        pid_t children[8];
        int n=0;
        for(;n<8;n++) {
            pid_t p=fork();
            if(p==0) { for(;;) pause(); }
            if(p<0) break;
            children[n]=p;
        }
        int err=errno;
        for(int i=0;i<n;i++) {
            OK(kill(children[i],SIGKILL)==0);
            OK(waitpid(children[i],NULL,0)==children[i]);
        }
        OK(n==3 && err==EAGAIN);
        puts("PASS NPROC refused fourth child for same UID");
    } else if(!strcmp(mode,"cpu")) {
        volatile unsigned n=0;
        for(;;) n++;
    } else if(!strcmp(mode,"hold")) {
        puts("READY");
        fflush(stdout);
        char c;
        OK(read(0,&c,1)==1);
    } else if(!strcmp(mode,"timeout")) {
        pid_t p=fork();
        OK(p>=0);
        if(p==0) { for(;;) pause(); }
        printf("LEADER %d\nDESCENDANT %d\n",getpid(),p);
        fflush(stdout);
        for(;;) pause();
    } else exit(78);
    exit(0);
}
int main(int argc,char **argv) {
    OK(argc==4 && getuid()==0);
    const char *site=argv[2], *mode=argv[3];
    OK(strlen(site)==1 && site[0]>='a' && site[0]<='c');
    uid_t uid=20001+(site[0]-'a');
    int root=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    OK(root>=0);
    int guard=lockfile(root,site);
    if(guard<0) { puts("BUSY site"); return 75; }
    if(!strcmp(mode,"lifecycle")) { puts("PASS lifecycle acquired"); return 0; }
    int slot=lockfile(root,"slot0");
    if(slot<0) slot=lockfile(root,"slot1");
    if(slot<0) { puts("BUSY global"); return 75; }
    int jail=openat(root,"jail",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    OK(jail>=0);
    pid_t p=fork();
    OK(p>=0);
    if(p==0) worker(uid,mode,jail);
    /* Parent holds stable locks; worker inherits none. */
    int status=0, done=0;
    for(int i=0;i<80;i++) {
        pid_t w=waitpid(p,&status,WNOHANG);
        OK(w>=0);
        if(w==p) { done=1; break; }
        usleep(100000);
    }
    if(!done) {
        OK(kill(-p,SIGKILL)==0);
        OK(waitpid(p,&status,0)==p);
        OK(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        puts("TIMEOUT group killed");
        return 124;
    }
    if(!strcmp(mode,"cpu")) {
        OK(WIFSIGNALED(status));
        OK(WTERMSIG(status)==SIGXCPU || WTERMSIG(status)==SIGKILL);
        printf("PASS CPU signal %d\n",WTERMSIG(status));
        return 0;
    }
    OK(WIFEXITED(status));
    return WEXITSTATUS(status);
}
