/* Disposable kernel-mechanics probe; not the publishing helper. */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UID ((uid_t)20001)
#define GID ((gid_t)20001)
#define CHECK(x) do { if (!(x)) { perror(#x); _exit(90); } } while (0)
static void put(const char *path, uid_t uid, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, mode);
    CHECK(fd >= 0); CHECK(write(fd, "fixture\n", 8) == 8);
    CHECK(fchown(fd, uid, GID) == 0); CHECK(close(fd) == 0);
}
static void worker(const char *root, const char *test) {
    gid_t g = GID, rg, eg, sg, groups[8];
    uid_t ru, eu, su;
    struct rlimit lim = { 4096, 4096 }, core = { 0, 0 };
    int fd, old;
    CHECK((old = open("/", O_RDONLY | O_DIRECTORY)) >= 3);
    CHECK(chroot(root) == 0); CHECK(chdir("/") == 0);
    closefrom(3);
    CHECK(fcntl(old, F_GETFD) == -1 && errno == EBADF);
    CHECK(setgroups(1, &g) == 0);
    CHECK(setresgid(GID, GID, GID) == 0);
    CHECK(setresuid(UID, UID, UID) == 0);
    CHECK(getresuid(&ru, &eu, &su) == 0 && ru == UID && eu == UID && su == UID);
    CHECK(getresgid(&rg, &eg, &sg) == 0 && rg == GID && eg == GID && sg == GID);
    CHECK(getgroups(8, groups) == 1 && groups[0] == GID);
    CHECK(setuid(0) == -1 && errno == EPERM);
    CHECK(setrlimit(RLIMIT_FSIZE, &lim) == 0);
    CHECK(setrlimit(RLIMIT_CORE, &core) == 0);
    CHECK(unveil("/www", "rwc") == 0);
    CHECK(unveil(NULL, NULL) == 0);
    CHECK(unveil("/private", "r") == -1);
    CHECK(pledge("stdio rpath wpath cpath", NULL) == 0);
    if (!strcmp(test, "write")) {
        CHECK((fd = open("/www/new", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600)) >= 0);
        CHECK(write(fd,"member",6) == 6); CHECK(fsync(fd) == 0); CHECK(close(fd) == 0);
        CHECK(rename("/www/new","/www/page") == 0);
    } else if (!strcmp(test, "private")) {
        CHECK(open("/private/sentinel", O_RDONLY) == -1);
        CHECK(open("/www/escape", O_RDONLY|O_NOFOLLOW) == -1);
        CHECK(open("/www/../private/sentinel", O_RDONLY) == -1);
        CHECK(open("/etc/passwd", O_RDONLY) == -1);
    } else if (!strcmp(test, "socket")) {
        (void)socket(AF_INET, SOCK_STREAM, 0); _exit(91);
    } else if (!strcmp(test, "exec")) {
        (void)execl("/bin/sh","sh",(char *)NULL); _exit(91);
    } else if (!strcmp(test, "fsize")) {
        char data[4096] = {0};
        CHECK((fd = open("/www/large",O_WRONLY|O_CREAT|O_EXCL,0600)) >= 0);
        CHECK(write(fd,data,sizeof(data)) == sizeof(data));
        (void)write(fd,data,1); _exit(91);
    }
    _exit(0);
}
int main(void) {
    char root[]="/tmp/kyriakon-publish.XXXXXXXX", path[1024];
    const char *tests[]={"write","private","socket","exec","fsize"};
    int status, bad=0; pid_t child;
    struct stat st;
    CHECK(getuid() == 0); CHECK(mkdtemp(root) != NULL);
    CHECK(chmod(root,0755) == 0);
    snprintf(path,sizeof(path),"%s/www",root); CHECK(mkdir(path,0700)==0);
    CHECK(chown(path,UID,GID)==0);
    snprintf(path,sizeof(path),"%s/www/page",root); put(path,UID,0600);
    snprintf(path,sizeof(path),"%s/private",root); CHECK(mkdir(path,0755)==0);
    snprintf(path,sizeof(path),"%s/private/sentinel",root); put(path,UID,0644);
    snprintf(path,sizeof(path),"%s/www/escape",root); CHECK(symlink("/private/sentinel",path)==0);
    printf("fixture=%s\n",root); fflush(stdout);
    for (size_t i=0;i<sizeof(tests)/sizeof(tests[0]);i++) {
        CHECK((child=fork()) >= 0);
        if (!child) worker(root,tests[i]);
        CHECK(waitpid(child,&status,0)==child);
        int expected = i<2 ? (WIFEXITED(status)&&WEXITSTATUS(status)==0) :
            (WIFSIGNALED(status)&&WTERMSIG(status)==(i==4?SIGXFSZ:SIGABRT));
        printf("%s %s raw_wait=%d\n",expected?"PASS":"FAIL",tests[i],status);
        fflush(stdout); bad |= !expected;
    }
    snprintf(path,sizeof(path),"%s/www/page",root);
    CHECK(stat(path,&st)==0 && st.st_uid==UID && st.st_gid==GID && st.st_size==6);
    puts("PASS replacement inode owner and size");
    snprintf(path,sizeof(path),"%s/www/large",root);
    CHECK(stat(path,&st)==0 && st.st_uid==UID && st.st_size==4096);
    puts("PASS hard RLIMIT_FSIZE bound (not filesystem quota)");
    return bad;
}
