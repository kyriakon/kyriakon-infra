/* Native receive-pack transport experiment. Root client is a fixture only. */
#include <sys/types.h>
#include <sys/resource.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { perror(#x); _exit(90); } } while (0)
int main(int argc,char **argv) {
    gid_t g=20001;
    struct rlimit core={0,0}, files={64,64}, cpu={10,10}, size={2097152,2097152};
    char *const env[]={"PATH=/bin","HOME=/nonexistent","LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1","GIT_CONFIG_GLOBAL=/dev/null","GIT_EXEC_PATH=/bin",
        "LD_LIBRARY_PATH=/usr/local/lib:/usr/lib",NULL};
    char *const args[]={"/bin/git","-c","safe.directory=/site.git",
        "-c","core.hooksPath=/hooks","-c","core.fsmonitor=false",
        "-c","receive.fsckObjects=true","-c","receive.maxInputSize=1048576",
        "-c","receive.autogc=false","-c","gc.auto=0",
        "-c","maintenance.auto=false","receive-pack","/site.git",NULL};
    const char *promises="stdio rpath wpath cpath fattr flock proc exec getpw prot_exec";
    CHECK(getuid()==0 && argc==3);
    CHECK(chroot(argv[1])==0 && chdir("/")==0);
    closefrom(3);
    CHECK(setgroups(1,&g)==0 && setresgid(g,g,g)==0);
    CHECK(setresuid(20001,20001,20001)==0);
    CHECK(setuid(0)==-1 && errno==EPERM);
    CHECK(open("/site.git/config",O_WRONLY)==-1);
    CHECK(unlink("/site.git/config")==-1);
    CHECK(open("/site.git/HEAD",O_WRONLY)==-1);
    CHECK(unlink("/site.git/HEAD")==-1);
    CHECK(setrlimit(RLIMIT_CORE,&core)==0);
    CHECK(setrlimit(RLIMIT_NOFILE,&files)==0);
    CHECK(setrlimit(RLIMIT_CPU,&cpu)==0);
    CHECK(setrlimit(RLIMIT_FSIZE,&size)==0);
    CHECK(pledge(promises,promises)==0);
    execve(args[0],args,env);
    perror("execve"); return 1;
}
