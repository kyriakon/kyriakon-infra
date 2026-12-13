/* Deterministic interleaving probe, disposable VM only. */
#include <sys/types.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { perror(#x); _exit(90); } } while (0)
int main(int argc,char **argv) {
    gid_t g=20001;
    char b[8]={0};
    int d,fd;
    CHECK(argc==2 && getuid()==0);
    alarm(20);
    CHECK(chroot(argv[1])==0 && chdir("/")==0);
    closefrom(3);
    CHECK(setgroups(1,&g)==0 && setresgid(g,g,g)==0);
    CHECK(setresuid(20001,20001,20001)==0);
    CHECK(unveil("/www","rwc")==0 && unveil(NULL,NULL)==0);
    CHECK(pledge("stdio rpath wpath cpath",NULL)==0);
    d=open("/www/docs",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    CHECK(d>=0);
    fd=openat(d,"page",O_RDONLY|O_NOFOLLOW);
    CHECK(fd>=0 && read(fd,b,3)==3);
    CHECK(memcmp(b,"old",3)==0 && close(fd)==0);
    fd=openat(d,"stage",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    CHECK(fd>=0 && write(fd,"worker",6)==6);
    CHECK(fsync(fd)==0 && close(fd)==0);
    CHECK(write(1,"ready\n",6)==6);
    CHECK(read(0,b,1)==1 && b[0]=='g');
    CHECK(renameat(d,"stage",d,"page")==0);
    CHECK(close(d)==0);
    return 0;
}
