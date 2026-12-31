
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
#include "fh_cache.h"
#include "attr.h"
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
#define PADDED_SIZE(n) (((n) + 3) & ~3U)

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

#define DIR_CURSORS 4

/* Keep the low bits for the ordinal, including for 32-bit clients. */
static cookie3 dir_generation(void)
{
    uint32 stamp = st_cache.st_mtime;

#if defined(__linux__) && !defined(AFS_SUPPORT)
    stamp ^= st_cache.st_mtim.tv_nsec;
#elif defined(__APPLE__) && !defined(AFS_SUPPORT)
    stamp ^= st_cache.st_mtimespec.tv_nsec;
#endif
    if (opt_32_bit_truncate)
        return (cookie3)(stamp & 0xfff) << 20;
    return (cookie3)stamp << 32;
}

static int resume_dir(const struct dir_cursor *cursor, U(const char *path),
                      cookie3 position)
{
    if (!cursor->stream || !position || cursor->position != position ||
        cursor->dir.st_dev != st_cache.st_dev ||
        cursor->dir.st_ino != st_cache.st_ino ||
        cursor->dir.st_mtime != st_cache.st_mtime ||
        cursor->dir.st_ctime != st_cache.st_ctime)
        return FALSE;

#if defined(__linux__) && !defined(AFS_SUPPORT)
    if (cursor->dir.st_mtim.tv_nsec != st_cache.st_mtim.tv_nsec ||
        cursor->dir.st_ctim.tv_nsec != st_cache.st_ctim.tv_nsec)
        return FALSE;
    return faccessat(AT_FDCWD, path, R_OK, AT_EACCESS) == 0;
#elif defined(__APPLE__) && !defined(AFS_SUPPORT)
    return opt_singleuser &&
           cursor->dir.st_mtimespec.tv_nsec == st_cache.st_mtimespec.tv_nsec &&
           cursor->dir.st_ctimespec.tv_nsec == st_cache.st_ctimespec.tv_nsec;
#else
    return FALSE;
#endif
}

static void close_dir(struct dir_cursor *cursor)
{
    if (cursor->stream)
        backend_closedir(cursor->stream);
    cursor->stream = NULL;
}

/* Return the XDR size of the optional attributes and filehandle. */
static size_t entry_info(entryplus3 *entry, const unfs3_fh_t *parent,
                         const char *path, backend_statstruct buf,
                         char *storage, struct svc_req *req)
{
    nfs_fh3 *handle = &entry->name_handle.post_op_fh3_u.handle;
    unfs3_fh_t *fh;
    uint32 gen;

    entry->name_handle.handle_follows = FALSE;
    entry->name_attributes.attributes_follow = FALSE;
    if (!strcmp(entry->name, ".") || !strcmp(entry->name, ".."))
        return 8;               /* two flags only */

    fix_dir_times(path, &buf);
    entry->name_attributes = get_post_buf(buf, req);
    gen = backend_get_gen(buf, FD_NONE, path);
    fh = fh_extend(parent, buf.st_dev, buf.st_ino, gen);
    if (!fh)
        return 88 + 4;          /* attributes and absent handle */

    *handle = fh_encode(fh, storage);
    entry->name_handle.handle_follows = TRUE;
    fh_cache_add(buf.st_dev, buf.st_ino, path);
    return 88 + 8 + PADDED_SIZE(handle->data.data_len);
}

/* READDIR and READDIRPLUS share the same cookies and directory order. */
nfsstat3 read_dir(const char *path, const unfs3_fh_t *parent,
                  const READDIRPLUS3args *args, struct svc_req *req,
                  dirlist3 *plain, dirlistplus3 *plus)
{
    static struct dir_cursor cursors[DIR_CURSORS];
    static unsigned int victim;
    struct dir_cursor *cursor = NULL;
    static entry3 entries[MAX_ENTRIES];
    static entryplus3 extended[MAX_ENTRIES];
    static char handles[MAX_ENTRIES][FH_MAXBUF];
    static char names[READDIR_TCP_SIZE];
    char *name = names;
    char scratch[NFS_MAXPATHLEN];
    backend_statstruct buf;
    struct dirent *this;
    cookie3 cookie = args->cookie;
    cookie3 mask = opt_32_bit_truncate ? 0xfffffULL : 0xffffffffULL;
    cookie3 generation = dir_generation();
    count3 count = args->maxcount;
    count3 dircount = args->dircount;
    count3 i = 0;
    int res;

    /* Only changes to this directory should invalidate its positions. */
    if (cookie && (cookie & ~mask) != generation)
        cookie = 0;
    cookie &= mask;

    if (count > READDIR_TCP_SIZE)
        count = READDIR_TCP_SIZE;
    if (count > READDIR_UDP_SIZE && get_socket_type(req) != SOCK_STREAM)
        count = READDIR_UDP_SIZE;
    if (count < RESOK_SIZE)
        return NFS3ERR_TOOSMALL;
    count -= RESOK_SIZE;

    /* Keep interleaved walks independent. Reuse free slots before eviction. */
    for (int slot = 0; slot < DIR_CURSORS; slot++) {
        if (resume_dir(&cursors[slot], path, cookie)) {
            cursor = &cursors[slot];
            break;
        }
        if (!cursors[slot].stream)
            cursor = &cursors[slot];
    }
    if (!cursor) {
        cursor = &cursors[victim++ % DIR_CURSORS];
        close_dir(cursor);
    }
    if (!cursor->stream) {
        cursor->stream = backend_opendir(path);
        if (!cursor->stream) {
            if (!(exports_opts & OPT_REMOVABLE) || !export_point(path))
                return readdir_err();
            /* No media inserted. */
            this = NULL;
            goto done;
        }
        cursor->dir = st_cache;
        cursor->position = 0;
        cursor->next = backend_readdir(cursor->stream);
        while (cursor->next && cursor->position < cookie) {
            cursor->next = backend_readdir(cursor->stream);
            cursor->position++;
        }
    }

    this = cursor->next;
    while (this && i < MAX_ENTRIES) {
        size_t len = strlen(this->d_name);
        size_t size = ENTRY_SIZE + PADDED_SIZE(len);
        /* Reserve 88 bytes for attributes, 8 for handle flag and length. */
        size_t extra = plus ? 88 + 8 + FH_MAXBUF : 0;
        fileid3 id;

        /* A small first page may only fit the two optional-field flags. */
        if (plus && !i && size + extra > count)
            extra = 8;
        if (size > dircount || size + extra > count) {
            if (i)
                break;
            close_dir(cursor);
            return NFS3ERR_TOOSMALL;
        }
#if defined(__linux__) && !defined(AFS_SUPPORT)
        /* Directory inodes can change at mount points. */
        if (!plus && this->d_type == DT_REG && this->d_ino)
            id = this->d_ino;
        else
#endif
        {
            res = snprintf(scratch, sizeof(scratch), "%s/%s",
                           strcmp(path, "/") ? path : "", this->d_name);
            if (res < 0 || res >= (int)sizeof(scratch)) {
                close_dir(cursor);
                return NFS3ERR_IO;
            }
#if defined(__linux__) && !defined(AFS_SUPPORT)
            res = fstatat(dirfd(cursor->stream), this->d_name, &buf,
                          AT_SYMLINK_NOFOLLOW);
#else
            res = backend_lstat(scratch, &buf);
#endif
            if (res == -1) {
                nfsstat3 status = readdir_err();

                close_dir(cursor);
                return status;
            }
            id = buf.st_ino;
        }
        if (opt_32_bit_truncate)
            id = (id >> 32) ^ (id & 0xffffffff);

        memcpy(name, this->d_name, len + 1);
        cookie = ++cursor->position | generation;
        if (plus) {
            extended[i].name = name;
            extended[i].fileid = id;
            extended[i].cookie = cookie;
            extended[i].nextentry = NULL;
            if (i)
                extended[i - 1].nextentry = &extended[i];
            if (extra == 8) {
                extended[i].name_attributes.attributes_follow = FALSE;
                extended[i].name_handle.handle_follows = FALSE;
            } else
                extra = entry_info(&extended[i], parent, scratch, buf,
                                   handles[i], req);
        } else {
            entries[i].name = name;
            entries[i].fileid = id;
            entries[i].cookie = cookie;
            entries[i].nextentry = NULL;
            if (i)
                entries[i - 1].nextentry = &entries[i];
        }
        name += len + 1;
        i++;
        dircount -= size;
        count -= size + extra;
        this = backend_readdir(cursor->stream);
    }
    cursor->next = this;
    if (!this || (exports_opts & OPT_REMOVABLE))
        close_dir(cursor);

  done:
    if (plus) {
        plus->entries = i ? extended : NULL;
        plus->eof = this == NULL;
    } else {
        plain->entries = i ? entries : NULL;
        plain->eof = this == NULL;
    }
    return NFS3_OK;
}
