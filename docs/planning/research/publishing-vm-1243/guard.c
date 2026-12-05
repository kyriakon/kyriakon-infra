/* Root-side lifecycle writer fixture. */
#include <sys/types.h>
#include <sys/file.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>
#define ROOT "/publishing-auth-fixture"
int main(void) {
    int fd, state;
    if(getuid()!=0) return 1;
    fd=open(ROOT "/guard",O_RDONLY|O_NOFOLLOW);
    if(fd<0) return 1;
    if(flock(fd,LOCK_EX|LOCK_NB)) {
        if(errno==EWOULDBLOCK) return 75;
        perror("flock"); return 1;
    }
    state=open(ROOT "/state",O_WRONLY|O_TRUNC|O_NOFOLLOW);
    if(state<0 || write(state,"S 1 1\n",6)!=6 || close(state)) return 1;
    if(close(fd)) return 1;
    return 0;
}
