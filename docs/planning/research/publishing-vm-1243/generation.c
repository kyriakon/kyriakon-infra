/* Disposable generation reader: never follow a link; no production integration. */
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"REFUSE %s\n",#x); exit(77); } } while(0)
static int dir(int at,const char *name) {
    int fd=openat(at,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    CHECK(fd>=0);
    struct stat s;
    CHECK(fstat(fd,&s)==0 && s.st_uid==0 && !(s.st_mode&022));
    return fd;
}
static int regular(int at,const char *name) {
    int fd=openat(at,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    struct stat s;
    CHECK(fd>=0 && fstat(fd,&s)==0 && S_ISREG(s.st_mode));
    return fd;
}
static void emit(int at,const char *name) {
    int fd=regular(at,name);
    char b[128];
    ssize_t n=read(fd,b,sizeof(b));
    CHECK(n>0 && n<(ssize_t)sizeof(b));
    CHECK(write(1,b,n)==n && close(fd)==0);
}
int main(int argc,char **argv) {
    char oid[42];
    struct stat s;
    CHECK(argc==3 && getuid()!=0);
    CHECK(unveil(argv[1],"r")==0 && unveil(NULL,NULL)==0);
    CHECK(pledge("stdio rpath",NULL)==0);
    int base=dir(AT_FDCWD,argv[1]);
    int state=dir(base,".published");
    int fd=regular(state,"current");
    CHECK(fstat(fd,&s)==0 && s.st_uid==0 && !(s.st_mode&022));
    CHECK(read(fd,oid,sizeof(oid))==41 && oid[40]=='\n');
    oid[40]=0;
    for(int i=0;i<40;i++)
        CHECK((oid[i]>='0'&&oid[i]<='9')||(oid[i]>='a'&&oid[i]<='f'));
    CHECK(close(fd)==0);
    int gen=dir(state,oid);
    int web=dir(gen,"www"), gem=dir(gen,"gemini");
    if(strcmp(argv[2],"pause")==0) {
        CHECK(write(1,"READY\n",6)==6);
        CHECK(read(0,oid,1)==1);
    } else CHECK(strcmp(argv[2],"read")==0);
    emit(gen,"commit");
    emit(web,"index.html");
    emit(gem,"index.gmi");
    CHECK(close(gem)==0 && close(web)==0 && close(gen)==0);
    CHECK(close(state)==0 && close(base)==0);
    return 0;
}
