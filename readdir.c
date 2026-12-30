
/*
 * UNFS3 readdir routine
 * (C) 2004, Pascal Schmidt
 * see file LICENSE for license details
 */

#include "config.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <rpc/rpc.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "nfs.h"
#include "mount.h"
#include "fh.h"
#include "readdir.h"
#include "backend.h"
#include "Config/exports.h"
#include "daemon.h"
#include "error.h"

/*
 * static READDIR3resok size with XDR overhead
 *
 * 88 bytes attributes, 8 bytes verifier, 4 bytes value_follows for
 * first entry, 4 bytes eof flag
 */
#define RESOK_SIZE 104

/*
 * static entry3 size with XDR overhead
 *
 * 8 bytes fileid, 4 bytes name length, 8 bytes cookie, 4 byte value_follows
 */
#define ENTRY_SIZE 24

/* At least four bytes of padded name data per entry. */
#define MAX_ENTRIES ((READDIR_TCP_SIZE - RESOK_SIZE) / (ENTRY_SIZE + 4))

/*
 * Keep the lookahead entry on its original stream. A retry or a different
 * offset can always reconstruct the position from the ordinal cookie.
 */
struct dir_cursor {
    backend_dirstream *stream;
    struct dirent *next;
    cookie3 position;
    backend_statstruct dir;
};

static struct dir_cursor cursor;

static int resume_dir(const char *path, cookie3 position)
{
    if (!cursor.stream || !position || cursor.position != position ||
        cursor.dir.st_dev != st_cache.st_dev ||
        cursor.dir.st_ino != st_cache.st_ino ||
        cursor.dir.st_mtime != st_cache.st_mtime ||
        cursor.dir.st_ctime != st_cache.st_ctime)
        return FALSE;

#if defined(__linux__) && !defined(AFS_SUPPORT)
    if (cursor.dir.st_mtim.tv_nsec != st_cache.st_mtim.tv_nsec ||
        cursor.dir.st_ctim.tv_nsec != st_cache.st_ctim.tv_nsec)
        return FALSE;
    return faccessat(AT_FDCWD, path, R_OK, AT_EACCESS) == 0;
#elif defined(__APPLE__) && !defined(AFS_SUPPORT)
    return opt_singleuser &&
           cursor.dir.st_mtimespec.tv_nsec == st_cache.st_mtimespec.tv_nsec &&
           cursor.dir.st_ctimespec.tv_nsec == st_cache.st_ctimespec.tv_nsec;
#else
    (void) path;
    return FALSE;
#endif
}

static void close_dir(void)
{
    if (cursor.stream)
        backend_closedir(cursor.stream);
    cursor.stream = NULL;
}

/*
 * perform a READDIR operation
 *
 * fh_decomp must be called directly before to fill the stat cache
 */
READDIR3res read_dir(const char *path, cookie3 cookie, cookieverf3 verf,
                     count3 count)
{
    READDIR3res result;
    READDIR3resok resok;
    cookie3 upper;
    static entry3 entry[MAX_ENTRIES];
    backend_statstruct buf;
    int res;
    struct dirent *this;
    count3 i, real_count;
    static char names[READDIR_TCP_SIZE];
    char *name = names;
    char scratch[NFS_MAXPATHLEN];

    /* check upper part of cookie */
    if(opt_32_bit_truncate) {
        upper = cookie & 0xFFF00000ULL;
    } else {
        upper = cookie & 0xFFFFFFFF00000000ULL;
    }
    if (cookie != 0 && upper != rcookie) {
        /* ignore cookie if unexpected so we restart from the beginning */
        cookie = 0;
    }
    if(opt_32_bit_truncate) {
        cookie &= 0xFFFFFULL;
    } else {
        cookie &= 0xFFFFFFFFULL;
    }

    if (count > READDIR_TCP_SIZE)
        count = READDIR_TCP_SIZE;

    /* account for size of information heading resok structure */
    real_count = RESOK_SIZE;

    /* We are always returning zero as a cookie verifier. One reason for this
       is that stat() on Windows seems to return cached st_mtime values,
       which gives spurious NFS3ERR_BAD_COOKIEs. Btw, here's what Peter
       Staubach has to say about cookie verifiers:

       "From my viewpoint, the cookieverifier was a failed experiment in NFS
       Version 3.  The semantics were never well understood nor supported by
       many local file systems.  The Solaris NFS server always returns zeros
       in the cookieverifier field." */
    memset(verf, 0, NFS3_COOKIEVERFSIZE);

    if (!resume_dir(path, cookie)) {
        close_dir();
        cursor.stream = backend_opendir(path);
        if (!cursor.stream) {
            if ((exports_opts & OPT_REMOVABLE) && export_point(path)) {
                /* No media inserted. */
                memset(&result, 0, sizeof(result));
                result.READDIR3res_u.resok.reply.eof = TRUE;
            } else
                result.status = readdir_err();
            return result;
        }
        cursor.dir = st_cache;
        cursor.position = 0;
        cursor.next = backend_readdir(cursor.stream);
        while (cursor.next && cursor.position < cookie) {
            cursor.next = backend_readdir(cursor.stream);
            cursor.position++;
        }
    }

    this = cursor.next;
    i = 0;
    while (this && i < MAX_ENTRIES) {
        size_t len = strlen(this->d_name);
        size_t size = ENTRY_SIZE + ((len + 3) & ~3U);

        if (real_count + size > count) {
            if (i)
                break;
            result.status = NFS3ERR_TOOSMALL;
            close_dir();
            return result;
        }
#if defined(__linux__) && !defined(AFS_SUPPORT)
        /* Directory inodes can change at mount points. */
        if (this->d_type == DT_REG && this->d_ino)
            entry[i].fileid = this->d_ino;
        else
#endif
        {
            res = snprintf(scratch, sizeof(scratch), "%s/%s",
                           strcmp(path, "/") ? path : "", this->d_name);
            if (res < 0 || res >= (int)sizeof(scratch)) {
                result.status = NFS3ERR_IO;
                close_dir();
                return result;
            }
            if (backend_lstat(scratch, &buf) == -1) {
                result.status = readdir_err();
                close_dir();
                return result;
            }
            entry[i].fileid = buf.st_ino;
        }
        if (opt_32_bit_truncate)
            entry[i].fileid = (entry[i].fileid >> 32) ^
                              (entry[i].fileid & 0xffffffff);

        memcpy(name, this->d_name, len + 1);
        entry[i].name = name;
        name += len + 1;
        entry[i].cookie = ++cursor.position | rcookie;
        entry[i].nextentry = NULL;
        if (i)
            entry[i - 1].nextentry = &entry[i];
        i++;
        real_count += size;
        this = backend_readdir(cursor.stream);
    }
    cursor.next = this;
    if (!this || (exports_opts & OPT_REMOVABLE))
        close_dir();

    resok.reply.entries = i ? entry : NULL;
    resok.reply.eof = this == NULL;

    memcpy(resok.cookieverf, verf, NFS3_COOKIEVERFSIZE);

    result.status = NFS3_OK;
    result.READDIR3res_u.resok = resok;

    return result;
}
