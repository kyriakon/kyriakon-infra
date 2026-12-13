/* Fixed data-only consumer fixture: no Git or shell in this process. */
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define LIMIT 4096
#define TOTAL 8192
#define COUNT 8
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"REFUSE %s\n",#x); _exit(77); } } while (0)
static int valid(char *s) {
    int depth=1, len=0;
    if(!*s || *s=='.') return 0;
    for(;*s;s++) {
        unsigned char c=(unsigned char)*s;
        if(c=='/') {
            if(!len || ++depth>4 || s[1]=='.') return 0;
            len=0;
        } else {
            if(!((c>='a'&&c<='z') || (c>='A'&&c<='Z') ||
                (c>='0'&&c<='9') || c=='-' || c=='_' || c=='.')) return 0;
            if(++len>64) return 0;
        }
    }
    return len>0;
}
static int makefile(int base,char *path) {
    int d=dup(base), next, fd;
    char *part=path, *slash;
    CHECK(d>=0);
    while((slash=strchr(part,'/'))!=NULL) {
        *slash=0;
        CHECK(mkdirat(d,part,0700)==0 || errno==EEXIST);
        next=openat(d,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
        CHECK(next>=0 && close(d)==0);
        d=next;
        part=slash+1;
    }
    fd=openat(d,part,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    CHECK(fd>=0 && close(d)==0);
    return fd;
}
int main(int argc,char **argv) {
    gid_t g=20001;
    struct rlimit f={LIMIT,LIMIT}, core={0,0}, nofile={32,32};
    char line[300], data[LIMIT], path[260], extra;
    unsigned long n, total=0;
    unsigned count=0;
    int d,fd;
    CHECK(argc==2 && getuid()==0);
    alarm(10);
    CHECK(chroot(argv[1])==0 && chdir("/")==0);
    closefrom(3);
    CHECK(setgroups(1,&g)==0 && setresgid(g,g,g)==0);
    CHECK(setresuid(20001,20001,20001)==0);
    CHECK(setrlimit(RLIMIT_FSIZE,&f)==0);
    CHECK(setrlimit(RLIMIT_CORE,&core)==0);
    CHECK(setrlimit(RLIMIT_NOFILE,&nofile)==0);
    CHECK(unveil("/stage","rwc")==0 && unveil(NULL,NULL)==0);
    CHECK(pledge("stdio rpath wpath cpath",NULL)==0);
    d=open("/stage",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    CHECK(d>=0);
    while(fgets(line,sizeof(line),stdin)) {
        if(strcmp(line,"END\n")==0) {
            CHECK(fgetc(stdin)==EOF && !ferror(stdin));
            CHECK(close(d)==0);
            printf("PASS bounded data-only staging: %u files %lu bytes\n",count,total);
            return 0;
        }
        CHECK(strchr(line,'\n')!=NULL);
        line[strcspn(line,"\n")]=0;
        CHECK(sscanf(line,"%lu %259s %c",&n,path,&extra)==2);
        CHECK(valid(path) && n<=LIMIT && ++count<=COUNT && total+n<=TOTAL);
        CHECK(fread(data,1,n,stdin)==n);
        fd=makefile(d,path);
        CHECK(write(fd,data,n)==(ssize_t)n && fsync(fd)==0 && close(fd)==0);
        total+=n;
    }
    CHECK(0); /* no END: never publish a truncated candidate */
    return 77;
}
