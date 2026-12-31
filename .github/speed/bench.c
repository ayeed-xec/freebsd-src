/*-
 * Copyright (c) 2026 Ayeed Shaikh <Ayeed.AI10@race.reva.edu.in>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/event.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

#define REPORT(name, iters, dt) do { \
    printf("%-24s %10.1f ns/op (%ld iters, %.3f s)\n", name, (dt)*1e9/(iters), (long)(iters), (double)(dt)); \
    fflush(stdout); } while (0)

#define BENCH(name, iters, init_code, op_code, fini_code) do { \
    { init_code; } \
    double t0 = now(); \
    for (long _i = 0; _i < (long)(iters); _i++) { op_code; } \
    double dt = now() - t0; \
    { fini_code; } \
    REPORT(name, iters, dt); \
} while (0)

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int turn, NPING;
static void *pong(void *arg) {
    (void)arg;
    for (int i = 0; i < NPING; i++) {
        pthread_mutex_lock(&mu);
        while (turn != 1) pthread_cond_wait(&cv, &mu);
        turn = 0;
        pthread_cond_signal(&cv);
        pthread_mutex_unlock(&mu);
    }
    return NULL;
}
static void *noop(void *arg) { (void)arg; return NULL; }

struct sched_attr {
    unsigned int size, sched_policy;
    unsigned long long sched_flags;
    int sched_nice;
    unsigned int sched_priority;
    unsigned long long sched_runtime, sched_deadline, sched_period;
    unsigned int sched_util_min, sched_util_max;
};

int main(void) {
    char buf[64] = "x";
    int pfd[2], spfd[2], dg[2];
    char name[32];
    struct stat st;
    long x;

    BENCH("getppid", 50000, {}, x = getppid(); (void)x, {});
    BENCH("getpid", 50000, {}, x = getpid(); (void)x, {});
    BENCH("clock_gettime", 50000, {}, { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); }, {});
    pipe(pfd);
    BENCH("pipe_1b_rt", 5000, {}, { write(pfd[1], buf, 1); read(pfd[0], buf, 1); }, { close(pfd[0]); close(pfd[1]); });
    int dn = open("/dev/null", O_WRONLY);
    BENCH("write_1b_devnull", 30000, {}, write(dn, buf, 1), close(dn));
    BENCH("open_close", 20000, {}, { int fd = open("/etc/hosts", O_RDONLY); if (fd >= 0) close(fd); }, {});
    BENCH("stat", 20000, {}, stat("/etc/hosts", &st), {});
    BENCH("tmpfs_create_write_unlink", 1000, {}, {
        int fd = open("/tmp/bench_f", O_CREAT|O_TRUNC|O_WRONLY, 0600);
        if (fd >= 0) { write(fd, buf, 1); close(fd); unlink("/tmp/bench_f"); }
    }, {});
    BENCH("ufs_create_write_unlink", 1000, {}, {
        int fd = open("/var/tmp/bench_f", O_CREAT|O_TRUNC|O_WRONLY, 0600);
        if (fd >= 0) { write(fd, buf, 1); close(fd); unlink("/var/tmp/bench_f"); }
    }, {});
    BENCH("fork_wait", 500, {}, {
        pid_t p = fork();
        if (p == 0) _exit(0);
        if (p > 0) waitpid(p, NULL, 0);
    }, {});
    BENCH("fork_exec_true", 100, {}, {
        pid_t p = fork();
        if (p == 0) { execl("/bin/true", "true", (char *)NULL); _exit(127); }
        if (p > 0) waitpid(p, NULL, 0);
    }, {});
    BENCH("thread_create_join", 500, {}, {
        pthread_t t; pthread_create(&t, NULL, noop, NULL); pthread_join(t, NULL);
    }, {});
    BENCH("mutex_uncontended", 500000, {}, { pthread_mutex_lock(&mu); pthread_mutex_unlock(&mu); }, {});
    NPING = 10000;
    {
        pthread_t t;
        turn = 0;
        double t0 = now();
        pthread_create(&t, NULL, pong, NULL);
        for (int i = 0; i < NPING; i++) {
            pthread_mutex_lock(&mu);
            while (turn != 0) pthread_cond_wait(&cv, &mu);
            turn = 1; pthread_cond_signal(&cv);
            pthread_mutex_unlock(&mu);
        }
        pthread_join(t, NULL);
        REPORT("mutex_cond_pingpong", NPING, now() - t0);
    }
    BENCH("mmap_fault_munmap", 1000, {}, {
        char *m = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
        if (m != MAP_FAILED) { m[0] = 1; munmap(m, 4096); }
    }, {});
    int kq = kqueue();
    BENCH("kqueue_add_del", 3000, {}, {
        struct kevent ke;
        EV_SET(&ke, 0, EVFILT_USER, EV_ADD|EV_CLEAR, 0, 0, NULL);
        kevent(kq, &ke, 1, NULL, 0, NULL);
        EV_SET(&ke, 0, EVFILT_USER, EV_DELETE, 0, 0, NULL);
        kevent(kq, &ke, 1, NULL, 0, NULL);
    }, close(kq));
    socketpair(AF_UNIX, SOCK_STREAM, 0, spfd);
    BENCH("unix_stream_1b_rt", 5000, {}, { write(spfd[0], buf, 1); read(spfd[1], buf, 1); }, { close(spfd[0]); close(spfd[1]); });
    socketpair(AF_UNIX, SOCK_DGRAM, 0, dg);
    BENCH("unix_dgram_1b_rt", 5000, {}, { write(dg[0], buf, 1); read(dg[1], buf, 1); }, { close(dg[0]); close(dg[1]); });
    struct sockaddr_in sa;
    socklen_t salen = sizeof(sa);
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
    bind(lfd, (struct sockaddr *)&sa, sizeof(sa));
    listen(lfd, 8);
    getsockname(lfd, (struct sockaddr *)&sa, &salen);
    BENCH("tcp_loopback_rt", 100, {}, {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(c, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            int a = accept(lfd, NULL, NULL);
            if (a >= 0) { write(c, buf, 1); read(a, buf, 1); close(a); }
            close(c);
        }
    }, close(lfd));
    int tfd = open("/tmp/bench_sync", O_CREAT|O_RDWR, 0600);
    BENCH("syncfs_tmpfs", 500, {}, { if (tfd >= 0) { write(tfd, buf, 1); fsync(tfd); } }, { if (tfd >= 0) close(tfd); unlink("/tmp/bench_sync"); });
    BENCH("fsync_tmpfs", 500, {}, { if (tfd >= 0) { write(tfd, buf, 1); fsync(tfd); } }, { if (tfd >= 0) close(tfd); unlink("/tmp/bench_sync"); });
    char *mm = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    BENCH("madvise_normal", 5000, {}, madvise(mm, 4096, MADV_NORMAL), {});
    close(dn);
    {
        static const char *extra[] = {
            "syncfs_syscall", "thr_getname_syscall",
            "mname_syscall", "sched_getattr_syscall",
        };
        for (size_t i = 0; i < sizeof(extra)/sizeof(extra[0]); i++) {
            fflush(stdout);
            pid_t p = fork();
            if (p == 0) {
                struct sched_attr sattr; memset(&sattr, 0, sizeof(sattr));
                int tfd2 = open("/tmp/bench_sync2", O_CREAT|O_RDWR, 0600);
                if (i == 0)
                    BENCH("syncfs_syscall", 1000, {}, { if (tfd2 >= 0) { write(tfd2, buf, 1); syscall(1000, tfd2); } }, { if (tfd2 >= 0) close(tfd2); unlink("/tmp/bench_sync2"); });
                else if (i == 1)
                    BENCH("thr_getname_syscall", 5000, {}, syscall(1002, 0, name, sizeof(name)), {});
                else if (i == 2)
                    BENCH("mname_syscall", 5000, {}, syscall(1005, mm, 4096, "benchname"), {});
                else
                    BENCH("sched_getattr_syscall", 5000, {}, syscall(1014, getpid(), &sattr, sizeof(sattr), 0), {});
                fflush(stdout);
                _exit(0);
            }
            int st;
            waitpid(p, &st, 0);
            if (WIFSIGNALED(st))
                printf("%-24s n/a (killed by signal %d: syscall not on this kernel)\n",
                    extra[i], WTERMSIG(st));
            fflush(stdout);
        }
    }
    printf("DONE\n");
    return 0;
}
