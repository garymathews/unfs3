
/*
 * UNFS3 file descriptor cache
 * (C) 2004, Pascal Schmidt
 * see file LICENSE for license details
 */

#include "config.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <rpc/rpc.h>
#ifdef HAVE_AIO_FSYNC
#include <aio.h>
#include <string.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <time.h>
#ifndef WIN32
#include <syslog.h>
#include <unistd.h>
#endif				       /* WIN32 */

#include "nfs.h"
#include "mount.h"
#include "fh.h"
#include "daemon.h"
#include "Config/exports.h"
#include "fd_cache.h"
#include "backend.h"

/*
 * intention of the file descriptor cache
 *
 * for READ operations, the intent is to open() the file on the first
 * access and to close() it when we hit EOF or after two seconds of
 * inactivity.
 *
 * for WRITE operations, the intent is to open() the file on the first
 * UNSTABLE access and to close() it when COMMIT is called or after
 * two seconds of inactivity.
 *
 * There are three states of an entry:
 * 1) Unused. use == 0.
 * 2) Open fd. use != 0, fd != -1.
 * 3) Pending fsync/close error, to be reported in next COMMIT or WRITE. use != 0, fd == -1.
 *
 * Handling fsync/close errors 100% correctly is very difficult for a
 * user space server. Although rare, fsync/close might fail, for
 * example when out of quota or closing a file on a NFS file
 * system. The most correct way of handling these errors would be to
 * keep track of "dirty" and failed ranges. However, this would
 * require runtime memory allocation, with no known upper bound, which
 * in turn can lead to DOS attacks etc. Our solution returns a
 * fsync/close error in the first WRITE or COMMIT
 * response. Additionally, the write verifier is changed. Subsequent
 * COMMITs may succeed even though data has been lost, but since the
 * verifier is changed, clients will notice this and re-send their
 * data. Eventually, with some luck, all clients will get an IO error.
 */

/* number of entries in fd cache */
#define FD_ENTRIES	256

/* The number of seconds to wait before closing inactive fd */
#define INACTIVE_TIMEOUT 2

/* The number of seconds to keep pending errors */
#define PENDING_ERROR_TIMEOUT 7200     /* 2 hours */

typedef struct {
    int next;                   /* bucket chain or free list */
    int fd;			/* open file descriptor */
    int kind;			/* read or write */
    time_t use;			/* last use */
    uint32 dev;			/* device */
    uint64 ino;			/* inode */
    uint32 gen;			/* inode generation */
} fd_cache_t;

static fd_cache_t fd_cache[FD_ENTRIES];
static int buckets[FD_ENTRIES];
static int first_free;

#ifdef HAVE_AIO_FSYNC
/* Each request owns its descriptor until aio_return consumes the result. */
static struct aiocb writeback[FD_ENTRIES];
static int flushing[FD_ENTRIES];

static int finish_writeback(int idx)
{
    const struct aiocb *request = &writeback[idx];
    int error;

    while ((error = aio_error(request)) == EINPROGRESS)
        aio_suspend(&request, 1, NULL);
    flushing[idx] = FALSE;
    if (aio_return(&writeback[idx]) == -1) {
        errno = error;
        return -1;
    }
    return 0;
}
#endif

static int bucket(uint32 dev, uint64 ino, int kind)
{
    return (dev ^ ino ^ (ino >> 32) ^ kind) % FD_ENTRIES;
}

/* statistics */
int fd_cache_readers = 0;
int fd_cache_writers = 0;

/*
 * initialize the fd cache
 */
void fd_cache_init(void)
{
    int i;

    for (i = 0; i < FD_ENTRIES; i++) {
        buckets[i] = -1;
        fd_cache[i].next = i + 1;
        fd_cache[i].fd = -1;
        fd_cache[i].kind = UNFS3_FD_READ;
        fd_cache[i].use = 0;
        fd_cache[i].dev = 0;
        fd_cache[i].ino = 0;
        fd_cache[i].gen = 0;
    }
    fd_cache[FD_ENTRIES - 1].next = -1;
    first_free = 0;
}

/*
 * find cache index to use for new entry
 * returns an empty slot if found, else return error
 */
static int fd_cache_unused(void)
{
    int idx = first_free;
    static time_t last_warning = 0;

    if (idx != -1) {
        first_free = fd_cache[idx].next;
        return idx;
    }

    /* Do not print warning more than once per 10 second */
    if (time(NULL) > last_warning + 10) {
        last_warning = time(NULL);
        logmsg(LOG_INFO,
               "fd cache full due to more than %d active files or pending IO errors",
               FD_ENTRIES);
    }

    return -1;
}

/*

 * remove an entry from the cache. The keep_on_error variable
 * indicates if the entry should be kept in the cache upon
 * fsync/close failures. It should be set to TRUE when fd_cache_del is
 * called from a code path which cannot report an IO error back to the
 * client through WRITE or COMMIT.
 */
static int fd_cache_del(int idx, int keep_on_error)
{
    int res1, res2;

    res1 = -1;

    if (fd_cache[idx].fd != -1) {
        if (fd_cache[idx].kind == UNFS3_FD_WRITE) {
            /* sync file data if writing descriptor */
            fd_cache_writers--;
#ifdef HAVE_AIO_FSYNC
            if (flushing[idx])
                res1 = finish_writeback(idx);
            else
#endif
                res1 = backend_fsync(fd_cache[idx].fd);
        } else {
            fd_cache_readers--;
            res1 = 0;
        }
        res2 = backend_close(fd_cache[idx].fd);
        fd_cache[idx].fd = -1;

        /* return -1 if something went wrong during sync or close */
        if (res1 == -1 || res2 == -1) {
            res1 = -1;
        }
    } else
        /* pending error */
        errno = EIO;

    if (res1 == -1 && !keep_on_error) {
        /* The verifier should not be changed until we actually report &
           remove the error */
        regenerate_write_verifier();
    }

    if (res1 != -1 || !keep_on_error) {
        fd_cache_t *entry = &fd_cache[idx];
        int *link = &buckets[bucket(entry->dev, entry->ino, entry->kind)];

        while (*link != idx)
            link = &fd_cache[*link].next;
        *link = entry->next;
        entry->next = first_free;
        first_free = idx;
        entry->use = 0;
    }

    return res1;
}

/*
 * add an entry to the cache
 */
static int fd_cache_add(int fd, unfs3_fh_t * ufh, int kind)
{
    int idx;

    idx = fd_cache_unused();
    if (idx != -1) {
        int key = bucket(ufh->dev, ufh->ino, kind);

        fd_cache[idx].next = buckets[key];
        buckets[key] = idx;

        /* update statistics */
        if (kind == UNFS3_FD_READ)
            fd_cache_readers++;
        else
            fd_cache_writers++;

        fd_cache[idx].fd = fd;
        fd_cache[idx].kind = kind;
        fd_cache[idx].use = time(NULL);
        fd_cache[idx].dev = ufh->dev;
        fd_cache[idx].ino = ufh->ino;
        fd_cache[idx].gen = ufh->gen;
    }
    return idx;
}

/* Pending write errors remain indexed until reported or expired. */
static int idx_by_fh(const unfs3_fh_t *fh, int kind)
{
    int i = buckets[bucket(fh->dev, fh->ino, kind)];

    for (; i != -1; i = fd_cache[i].next) {
        fd_cache_t *entry = &fd_cache[i];

        if (entry->kind == kind && entry->dev == fh->dev &&
            entry->ino == fh->ino && entry->gen == fh->gen)
            return i;
    }
    return -1;
}

/*
 * open a file descriptor
 * uses fd from cache if possible
 */
int fd_open(const char *path, nfs_fh3 nfh, int kind, stable_how stable,
            int *slot)
{
    int idx, res, fd;
    backend_statstruct buf;
    unfs3_fh_t fh = fh_decode(&nfh);

    idx = idx_by_fh(&fh, kind);
    *slot = idx;

#ifdef HAVE_AIO_FSYNC
    /* Finish an idle flush before opening this file for another write. */
    if (idx != -1 && flushing[idx]) {
        if (fd_cache_del(idx, FALSE) == -1)
            return -1;
        *slot = idx = -1;
    }
#endif
    if (idx != -1) {
        if (fd_cache[idx].fd == -1) {
            /* pending error, report to client and remove from cache */
            fd_cache_del(idx, FALSE);
            return -1;
        }
        return fd_cache[idx].fd;
    } else {
        /* call open to obtain new fd */
        if (kind == UNFS3_FD_READ)
            fd = backend_open(path, O_RDONLY);
        else {
            int flags = O_WRONLY;

#ifdef __linux__
            /* A stable write can commit data in the pwrite itself. */
            if (stable != UNSTABLE)
                flags |= stable == DATA_SYNC ? O_DSYNC : O_SYNC;
#endif
            fd = backend_open(path, flags);
        }
        if (fd == -1)
            return -1;

        /* check for local fs race */
        res = backend_fstat(fd, &buf);
        if ((res == -1) ||
            (fh.dev != buf.st_dev || fh.ino != buf.st_ino ||
             fh.gen != backend_get_gen(buf, fd, path))) {
            /*
             * local fs changed meaning of path between
             * calling NFS operation doing fh_decomp and
             * arriving here
             *
             * set errno to ELOOP to make calling NFS
             * operation return NFS3ERR_STALE
             */
            backend_close(fd);
            errno = ELOOP;
            return -1;
        }

        /*
         * success, add to cache for later use
         */
        if (kind == UNFS3_FD_READ || stable == UNSTABLE)
            *slot = fd_cache_add(fd, &fh, kind);
        return fd;
    }
}

/*
 * close a file descriptor
 * returns error number from real close() if applicable
 */
int fd_close(int fd, int idx, int kind, int really_close)
{
    int res1 = 0, res2 = 0;

    if (idx != -1) {
        /* update usage time of cache entry */
        fd_cache[idx].use = time(NULL);

        if (really_close == FD_CLOSE_REAL)
            /* delete entry on real close, will close() fd */
            return fd_cache_del(idx, FALSE);
        else
            return 0;
    } else {
        /* A full cache can also leave an unstable write uncached. */
#ifdef __linux__
        if (kind == UNFS3_FD_WRITE && really_close == FD_CLOSE_VIRT)
#else
        if (kind == UNFS3_FD_WRITE)
#endif
            res1 = backend_fsync(fd);

        res2 = backend_close(fd);

        if (res1 != 0)
            return res1;
        else
            return res2;
    }
}

/*
 * sync file descriptor data to disk
 */
int fd_sync(nfs_fh3 nfh)
{
    int idx;
    unfs3_fh_t fh = fh_decode(&nfh);

    idx = idx_by_fh(&fh, UNFS3_FD_WRITE);
    if (idx != -1)
        /* delete entry, will fsync() and close() the fd */
        return fd_cache_del(idx, FALSE);
    else
        return 0;
}

/*
 * purge/shutdown the cache
 */
void fd_cache_purge(void)
{
    int i;

    /* close any open file descriptors we still have */
    for (i = 0; i < FD_ENTRIES; i++) {
        if (fd_cache[i].use != 0) {
            if (fd_cache_del(i, TRUE) == -1)
                logmsg(LOG_CRIT,
                       "Error during shutdown fsync/close for dev %lu, inode %lu",
                       fd_cache[i].dev, fd_cache[i].ino);

        }
    }
}

/*
 * close inactive fds
 */
void fd_cache_close_inactive(void)
{
    static time_t last_scan;
    time_t now;
    int i;
    int found_error = 0;
    int active_error = 0;

    /* Entries and deadlines have one-second resolution. */
    now = time(NULL);
    if (now == last_scan)
        return;
    last_scan = now;

    for (i = 0; i < FD_ENTRIES; i++) {
        /* Check for inactive open fds */
        if (fd_cache[i].use && fd_cache[i].fd != -1 &&
            fd_cache[i].use + INACTIVE_TIMEOUT < now) {
#ifdef HAVE_AIO_FSYNC
            if (flushing[i]) {
                if (aio_error(&writeback[i]) == EINPROGRESS)
                    continue;
            } else if (opt_singleuser && fd_cache[i].kind == UNFS3_FD_WRITE) {
                struct aiocb *request = &writeback[i];

                memset(request, 0, sizeof(*request));
                request->aio_fildes = fd_cache[i].fd;
                request->aio_sigevent.sigev_notify = SIGEV_NONE;
                if (aio_fsync(O_SYNC, request) == 0) {
                    flushing[i] = TRUE;
                    continue;
                }
            }
#endif
            fd_cache_del(i, TRUE);
        }

        /* Check for inactive pending errors */
        if (fd_cache[i].use && fd_cache[i].fd == -1) {
            found_error = 1;
            if (fd_cache[i].use + PENDING_ERROR_TIMEOUT > now)
                active_error = 1;
        }
    }

    if (found_error && !active_error) {
        /* All pending errors are old. Delete them all from the table and
           generate new verifier. This is done to prevent the table from
           filling up with old pending errors, perhaps for files that never
           will be written again. In this case, we throw away the errors, and
           change the server verifier. If clients has pending COMMITs, they
           will notify the changed verifier and re-send. */
        for (i = 0; i < FD_ENTRIES; i++) {
            if (fd_cache[i].use && fd_cache[i].fd == -1) {
                fd_cache_del(i, FALSE);
            }
        }
        regenerate_write_verifier();
    }
}
