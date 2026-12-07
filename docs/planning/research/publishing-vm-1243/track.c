/* Probe kqueue descendant observations; synthetic bounded processes only. */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#define OK(x) do { if(!(x)) { perror(#x); exit(78); } } while(0)
int main(void) {
    alarm(12);
    int start[2], report[2];
    OK(pipe(start)==0 && pipe(report)==0);
    pid_t p=fork();
    OK(p>=0);
    if(!p) {
        OK(close(start[1])==0 && close(report[0])==0);
        OK(setpgid(0,0)==0);
        char c;
        OK(read(start[0],&c,1)==1);
        gid_t g=20001;
        OK(setgroups(1,&g)==0 && setresgid(g,g,g)==0);
        OK(setresuid(g,g,g)==0);
        OK(pledge("stdio proc",NULL)==0);
        pid_t child=fork();
        OK(child>=0);
        if(!child) {
            alarm(8);
            OK(setsid()==getpid());
            pid_t me=getpid();
            OK(write(report[1],&me,sizeof(me))==sizeof(me));
            for(;;) pause();
        }
        alarm(8);
        for(;;) pause();
    }
    OK(close(start[0])==0 && close(report[1])==0);
    int k=kqueue();
    OK(k>=0);
    struct kevent e;
    EV_SET(&e,p,EVFILT_PROC,EV_ADD|EV_ENABLE,
        NOTE_FORK|NOTE_TRACK|NOTE_EXIT,0,NULL);
    OK(kevent(k,&e,1,NULL,0,NULL)==0);
    OK(write(start[1],"x",1)==1);
    pid_t child;
    OK(read(report[0],&child,sizeof(child))==sizeof(child));
    OK(child>0 && getpgid(child)==child && getsid(child)==child);
    struct timespec timeout={2,0};
    int tracked=0;
    for(int i=0;i<4 && !tracked;i++) {
        OK(kevent(k,NULL,0,&e,1,&timeout)==1);
        OK(!(e.flags&EV_ERROR) && !(e.fflags&NOTE_TRACKERR));
        if(e.ident==(uintptr_t)child && (e.fflags&NOTE_CHILD)) tracked=1;
    }
    OK(tracked);
    puts("PASS NOTE_TRACK observed descendant in separate session");
    OK(kill(-p,SIGKILL)==0 && waitpid(p,NULL,0)==p);
    OK(kill(child,0)==0);
    puts("OBSERVED process-group cancellation left separate session alive");
    /* This PID came from a live, controlled child, not a stored record. */
    OK(kill(child,SIGKILL)==0);
    int exited=0;
    for(int i=0;i<4 && !exited;i++) {
        OK(kevent(k,NULL,0,&e,1,&timeout)==1);
        OK(!(e.flags&EV_ERROR) && !(e.fflags&NOTE_TRACKERR));
        if(e.ident==(uintptr_t)child && (e.fflags&NOTE_EXIT)) exited=1;
    }
    OK(exited);
    puts("PASS tracked descendant exit observed");
    return 0;
}
