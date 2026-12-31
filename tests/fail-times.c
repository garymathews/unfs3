/* Linux-only fault injection, loaded into the test daemon, never installed. */
#define _GNU_SOURCE
#include <sys/stat.h>
#include <sys/time.h>
#include <dlfcn.h>
#include <errno.h>
#include <time.h>

int futimens(int fd, const struct timespec times[2])
{
    int (*next)(int, const struct timespec *) = dlsym(RTLD_NEXT, "futimens");

    if (times && times[1].tv_sec == 1612345678) {
        errno = EPERM;
        return -1;
    }
    return next(fd, times);
}

int utimensat(int fd, const char *path, const struct timespec times[2], int flags)
{
    int (*next)(int, const char *, const struct timespec *, int) =
        dlsym(RTLD_NEXT, "utimensat");

    if (times && times[1].tv_sec == 1612345678) {
        errno = EPERM;
        return -1;
    }
    return next(fd, path, times, flags);
}

int futimes(int fd, const struct timeval times[2])
{
    int (*next)(int, const struct timeval *) = dlsym(RTLD_NEXT, "futimes");

    if (times && times[1].tv_sec == 1612345678) {
        errno = EPERM;
        return -1;
    }
    return next(fd, times);
}

int lutimes(const char *path, const struct timeval times[2])
{
    int (*next)(const char *, const struct timeval *) = dlsym(RTLD_NEXT, "lutimes");

    if (times && times[1].tv_sec == 1612345678) {
        errno = EPERM;
        return -1;
    }
    return next(path, times);
}
