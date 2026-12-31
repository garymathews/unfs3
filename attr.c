
/*
 * UNFS3 attribute handling
 * (C) 2004, Pascal Schmidt
 * see file LICENSE for license details
 */

#include "config.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <rpc/rpc.h>
#include <fcntl.h>
#include <time.h>
#ifndef WIN32
#include <unistd.h>
#endif
#include <utime.h>
#include <errno.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>

#include "backend.h"
#include "nfs.h"
#include "attr.h"
#include "error.h"
#include "fh.h"
#include "fh_cache.h"
#include "daemon.h"
#include "user.h"
#include "Config/exports.h"

/*
 * check whether stat_cache is for a regular file
 *
 * fh_decomp must be called before to fill the stat cache
 */
nfsstat3 is_reg(void)
{
    if (!st_cache_valid)
        return NFS3ERR_STALE;
    else if (S_ISREG(st_cache.st_mode))
        return NFS3_OK;
    else
        return NFS3ERR_INVAL;
}

/*
 * find stat bit corresponding to given NFS file type
 */
mode_t type_to_mode(ftype3 ftype)
{
    switch (ftype) {
        case NF3REG:
            return S_IFREG;
        case NF3DIR:
            return S_IFDIR;
        case NF3LNK:
            return S_IFLNK;
        case NF3CHR:
            return S_IFCHR;
        case NF3BLK:
            return S_IFBLK;
        case NF3FIFO:
            return S_IFIFO;
        case NF3SOCK:
            return S_IFSOCK;
    }

    /* fix gcc warning */
    return 0;
}

/*
 * post_op_attr for error returns
 */
#ifdef __GNUC__
static post_op_attr error_attr = {.attributes_follow = FALSE };
#else
static post_op_attr error_attr = { FALSE };
#endif

/*
 * return pre-operation attributes
 *
 * fh_decomp must be called before to fill the stat cache
 */
pre_op_attr get_pre_cached(void)
{
    pre_op_attr result;

    if (!st_cache_valid) {
        result.attributes_follow = FALSE;
        return result;
    }

    result.attributes_follow = TRUE;

    result.pre_op_attr_u.attributes.size = st_cache.st_size;
    result.pre_op_attr_u.attributes.mtime.seconds = st_cache.st_mtime;
    result.pre_op_attr_u.attributes.mtime.nseconds = backend_mtime_nsec(st_cache);
    result.pre_op_attr_u.attributes.ctime.seconds = st_cache.st_ctime;
    result.pre_op_attr_u.attributes.ctime.nseconds = backend_ctime_nsec(st_cache);

    return result;
}

/*
 * compute post-operation attributes given a stat buffer
 */
post_op_attr get_post_buf(backend_statstruct buf, struct svc_req * req)
{
    post_op_attr result;

    result.attributes_follow = TRUE;

    if (S_ISDIR(buf.st_mode))
        result.post_op_attr_u.attributes.type = NF3DIR;
    else if (S_ISBLK(buf.st_mode))
        result.post_op_attr_u.attributes.type = NF3BLK;
    else if (S_ISCHR(buf.st_mode))
        result.post_op_attr_u.attributes.type = NF3CHR;
#ifdef S_ISLNK
    else if (S_ISLNK(buf.st_mode))
        result.post_op_attr_u.attributes.type = NF3LNK;
#endif				       /* S_ISLNK */
#ifdef S_ISSOCK
    else if (S_ISSOCK(buf.st_mode))
        result.post_op_attr_u.attributes.type = NF3SOCK;
#endif				       /* S_ISSOCK */
    else if (S_ISFIFO(buf.st_mode))
        result.post_op_attr_u.attributes.type = NF3FIFO;
    else
        result.post_op_attr_u.attributes.type = NF3REG;

    /* adapt permissions for executable files */
    if (opt_readable_executables && S_ISREG(buf.st_mode)) {
        if (buf.st_mode & S_IXUSR)
            buf.st_mode |= S_IRUSR;
        if (buf.st_mode & S_IXGRP)
            buf.st_mode |= S_IRGRP;
        if (buf.st_mode & S_IXOTH)
            buf.st_mode |= S_IROTH;
    }

    result.post_op_attr_u.attributes.mode = buf.st_mode & 0xFFFF;
    result.post_op_attr_u.attributes.nlink = buf.st_nlink;

    /* If -s, translate uids */
    if (opt_singleuser) {
        unsigned int req_uid = 0;
        unsigned int req_gid = 0;
        struct authunix_parms *auth = (struct authunix_parms *) req->rq_clntcred;
        static uid_t ruid;
        static gid_t rgid;
        static int initialized;

        /* The server's real IDs are fixed in single-user mode. */
        if (!initialized) {
            ruid = backend_getuid();
            rgid = backend_getgid();
            initialized = TRUE;
        }

        if (req->rq_cred.oa_flavor == AUTH_UNIX) {
            req_uid = auth->aup_uid;
            req_gid = auth->aup_gid;
        }

        if ((buf.st_uid == ruid) || (ruid == 0))
            result.post_op_attr_u.attributes.uid = req_uid;
        else
            result.post_op_attr_u.attributes.uid = 0;

        if ((buf.st_gid == rgid) || (ruid == 0))
            result.post_op_attr_u.attributes.gid = req_gid;
        else
            result.post_op_attr_u.attributes.gid = 0;
    } else {
        /* Normal case */
        result.post_op_attr_u.attributes.uid = buf.st_uid;
        result.post_op_attr_u.attributes.gid = buf.st_gid;
    }

    result.post_op_attr_u.attributes.size = buf.st_size;
    result.post_op_attr_u.attributes.used = buf.st_blocks * 512;
    result.post_op_attr_u.attributes.rdev.specdata1 =
        (buf.st_rdev >> 8) & 0xFF;
    result.post_op_attr_u.attributes.rdev.specdata2 = buf.st_rdev & 0xFF;
    result.post_op_attr_u.attributes.fsid = buf.st_dev;

    /* If this is a removable export point, we should return the preset fsid
       for all objects which resides in the same file system as the exported
       directory */
    if (exports_opts & OPT_REMOVABLE) {
        backend_statstruct epbuf;

        if (backend_lstat(export_path, &epbuf) != -1 &&
            buf.st_dev == epbuf.st_dev) {
            result.post_op_attr_u.attributes.fsid = export_fsid;
        }
    }

    /* Always truncate fsid to a 32-bit value, even though the fsid is
       defined as a uint64. We only use 32-bit variables for
       fsid/dev_t:s internally. This caused problems on systems where
       dev_t is signed, such as 32-bit OS X. */
    result.post_op_attr_u.attributes.fsid &= 0xFFFFFFFF;

    if(opt_32_bit_truncate) {
        /* Recent Linux kernels (2.6.24 and newer) expose large fileids even to
           non-LFS 32-bit applications, unless kernel parameter
           nfs.enable_ino64=0. This means that applications will fail with
           EOVERFLOW. On Windows, we always have large st_ino:s. To avoid
           trouble, we truncate to 32 bits */
        result.post_op_attr_u.attributes.fileid =
            (buf.st_ino >> 32) ^ (buf.st_ino & 0xffffffff);
    } else {
        result.post_op_attr_u.attributes.fileid = buf.st_ino;
    }

    result.post_op_attr_u.attributes.atime.seconds = buf.st_atime;
    result.post_op_attr_u.attributes.atime.nseconds = backend_atime_nsec(buf);
    result.post_op_attr_u.attributes.mtime.seconds = buf.st_mtime;
    result.post_op_attr_u.attributes.mtime.nseconds = backend_mtime_nsec(buf);
    result.post_op_attr_u.attributes.ctime.seconds = buf.st_ctime;
    result.post_op_attr_u.attributes.ctime.nseconds = backend_ctime_nsec(buf);

    return result;
}

/*
 * lowlevel routine for getting post-operation attributes
 */
static post_op_attr get_post_ll(const char *path, uint32 dev, uint64 ino,
                                struct svc_req *req)
{
    backend_statstruct buf;
    int res;

    if (!path)
        return error_attr;

    res = backend_lstat(path, &buf);
    if (res == -1)
        return error_attr;

    /* protect against local fs race */
    if (dev != buf.st_dev || ino != buf.st_ino)
        return error_attr;

    fix_dir_times(path, &buf);

    return get_post_buf(buf, req);
}

/*
 * return post-operation attributes, using fh for old dev/ino
 */
post_op_attr get_post_attr(const char *path, nfs_fh3 nfh,
                           struct svc_req * req)
{
    unfs3_fh_t fh = fh_decode(&nfh);

    return get_post_ll(path, fh.dev, fh.ino, req);
}

/*
 * return post-operation attributes, using stat cache for old dev/ino
 */
post_op_attr get_post_stat(const char *path, struct svc_req * req)
{
    return get_post_ll(path, st_cache.st_dev, st_cache.st_ino, req);
}

/*
 * return post-operation attributes using stat cache
 *
 * fd_decomp must be called before to fill the stat cache
 */
post_op_attr get_post_cached(struct svc_req * req)
{
    if (!st_cache_valid)
        return error_attr;

    return get_post_buf(st_cache, req);
}

/* Validate before any create, truncate, or ownership change. */
static int valid_time(time_how how, const nfstime3 *value)
{
    if (how == DONT_CHANGE || how == SET_TO_SERVER_TIME)
        return TRUE;
    if (how != SET_TO_CLIENT_TIME || value->nseconds >= 1000000000)
        return FALSE;
    return (uint64)(time_t)value->seconds == value->seconds;
}

static nfsstat3 check_time(sattr3 attr)
{
    if (!valid_time(attr.atime.set_it, &attr.atime.set_atime_u.atime) ||
        !valid_time(attr.mtime.set_it, &attr.mtime.set_mtime_u.mtime))
        return NFS3ERR_INVAL;
    return NFS3_OK;
}

/* Platform timestamp operations, without following a symlink target. */
static nfsstat3 apply_time(const char *path, int fd,
                           const struct timespec stamps[2], mode_t mode)
{
    int res;

    (void)fd;
    (void)mode;
#ifdef WIN32
    res = win_set_times(path, fd, stamps);
#elif HAVE_FUTIMENS && HAVE_UTIMENSAT
    if (fd >= 0)
        res = futimens(fd, stamps);
    else
        res = utimensat(AT_FDCWD, path, stamps, AT_SYMLINK_NOFOLLOW);
#else
    struct timeval legacy[2];
    int i;

    for (i = 0; i < 2; i++) {
        legacy[i].tv_sec = stamps[i].tv_sec;
        legacy[i].tv_usec = stamps[i].tv_nsec / 1000;
    }
#if HAVE_FUTIMES
    if (fd >= 0)
        res = futimes(fd, legacy);
    else
#endif
#if HAVE_LUTIMES
        res = backend_lutimes(path, legacy);
#else
    {
        if (S_ISLNK(mode))
            return NFS3ERR_NOTSUPP;
        res = backend_utimes(path, legacy);
    }
#endif
#endif
    if (res == -1)
        return setattr_err();
    return NFS3_OK;
}

/* Use the open object where possible and preserve untouched timestamps. */
static nfsstat3 set_time(const char *path, int fd, backend_statstruct buf,
                         sattr3 attr)
{
    struct timespec stamps[2];
    time_how how[2] = {attr.atime.set_it, attr.mtime.set_it};
    const nfstime3 *value[2] = {&attr.atime.set_atime_u.atime,
                                &attr.mtime.set_mtime_u.mtime
                               };
    time_t now = time(NULL);
    int i;

    if (how[0] == DONT_CHANGE && how[1] == DONT_CHANGE)
        return NFS3_OK;

    stamps[0].tv_sec = buf.st_atime;
    stamps[0].tv_nsec = backend_atime_nsec(buf);
    stamps[1].tv_sec = buf.st_mtime;
    stamps[1].tv_nsec = backend_mtime_nsec(buf);
    for (i = 0; i < 2; i++) {
        if (how[i] == SET_TO_CLIENT_TIME) {
            stamps[i].tv_sec = value[i]->seconds;
            stamps[i].tv_nsec = value[i]->nseconds;
        } else if (how[i] == SET_TO_SERVER_TIME) {
            stamps[i].tv_sec = now;
            stamps[i].tv_nsec = 0;
        }
#if HAVE_FUTIMENS && HAVE_UTIMENSAT && !defined(WIN32)
        if (how[i] == DONT_CHANGE)
            stamps[i].tv_nsec = UTIME_OMIT;
        else if (how[i] == SET_TO_SERVER_TIME)
            stamps[i].tv_nsec = UTIME_NOW;
#endif
    }
    return apply_time(path, fd, stamps, buf.st_mode);
}

/* Refresh metadata before applying times, including after a truncate. */
nfsstat3 set_object_time(const char *path, int fd, sattr3 attr)
{
    backend_statstruct buf;
    nfsstat3 status = check_time(attr);
    int res;

    if (status != NFS3_OK)
        return status;
    if (attr.atime.set_it == DONT_CHANGE && attr.mtime.set_it == DONT_CHANGE)
        return NFS3_OK;
    res = fd >= 0 ? backend_fstat(fd, &buf) : backend_lstat(path, &buf);
    if (res == -1)
        return setattr_err();
    return set_time(path, fd, buf, attr);
}

/*
 * race unsafe setting of attributes
 */
static nfsstat3 set_attr_unsafe(const char *path, nfs_fh3 nfh, sattr3 new)
{
    unfs3_fh_t fh = fh_decode(&nfh);
    uid_t new_uid;
    gid_t new_gid;
    backend_statstruct buf;
    int res;

    res = backend_lstat(path, &buf);
    if (res != 0)
        return NFS3ERR_STALE;

    /* check local fs race */
    if (buf.st_dev != fh.dev || buf.st_ino != fh.ino)
        return NFS3ERR_STALE;

    /* set file size */
    if (new.size.set_it == TRUE) {
        res = backend_truncate(path, new.size.set_size3_u.size);
        if (res == -1)
            return setattr_err();
    }

    /* set uid and gid */
    if (new.uid.set_it == TRUE || new.gid.set_it == TRUE) {
        if (new.uid.set_it == TRUE)
            new_uid = new.uid.set_uid3_u.uid;
        else
            new_uid = -1;
        if (new_uid == buf.st_uid)
            new_uid = -1;

        if (new.gid.set_it == TRUE)
            new_gid = new.gid.set_gid3_u.gid;
        else
            new_gid = -1;

        res = backend_lchown(path, new_uid, new_gid);
        if (res == -1)
            return setattr_err();
    }

    /* set mode */
    if (new.mode.set_it == TRUE) {
        res = backend_chmod(path, new.mode.set_mode3_u.mode);
        if (res == -1)
            return setattr_err();
    }

    return set_object_time(path, -1, new);
}

/*
 * set attributes of an object
 */
nfsstat3 set_attr(const char *path, nfs_fh3 nfh, sattr3 new)
{
    unfs3_fh_t fh = fh_decode(&nfh);
    int res, fd;
    uid_t new_uid;
    gid_t new_gid;
    backend_statstruct buf;
    nfsstat3 status = check_time(new);

    if (status != NFS3_OK)
        return status;
    res = backend_lstat(path, &buf);
    if (res != 0)
        return NFS3ERR_STALE;

    /*
     * don't open(2) device nodes, it could trigger
     * module loading on the server
     */
    if (S_ISBLK(buf.st_mode) || S_ISCHR(buf.st_mode))
        return set_attr_unsafe(path, nfh, new);

#ifdef S_ISLNK
    /*
     * opening a symlink would open the underlying file,
     * don't try to do that
     */
    if (S_ISLNK(buf.st_mode))
        return set_attr_unsafe(path, nfh, new);
#endif

    /*
     * open object for atomic setting of attributes
     */
    fd = backend_open(path, O_WRONLY | O_NONBLOCK);
    if (fd == -1)
        fd = backend_open(path, O_RDONLY | O_NONBLOCK);

    if (fd == -1)
        return set_attr_unsafe(path, nfh, new);

    res = backend_fstat(fd, &buf);
    if (res == -1) {
        backend_close(fd);
        return NFS3ERR_STALE;
    }

    /* check local fs race */
    if (fh.dev != buf.st_dev || fh.ino != buf.st_ino ||
        fh.gen != backend_get_gen(buf, fd, path)) {
        backend_close(fd);
        return NFS3ERR_STALE;
    }

    /* set file size */
    if (new.size.set_it == TRUE) {
        res = backend_ftruncate(fd, new.size.set_size3_u.size);
        if (res == -1) {
            backend_close(fd);
            return setattr_err();
        }
    }

    /* set uid and gid */
    if (new.uid.set_it == TRUE || new.gid.set_it == TRUE) {
        if (new.uid.set_it == TRUE)
            new_uid = new.uid.set_uid3_u.uid;
        else
            new_uid = -1;
        if (new_uid == buf.st_uid)
            new_uid = -1;

        if (new.gid.set_it == TRUE)
            new_gid = new.gid.set_gid3_u.gid;
        else
            new_gid = -1;

        res = backend_fchown(fd, new_uid, new_gid);
        if (res == -1) {
            backend_close(fd);
            return setattr_err();
        }
    }

    /* set mode */
    if (new.mode.set_it == TRUE) {
        res = backend_fchmod(fd, new.mode.set_mode3_u.mode);
        if (res == -1) {
            backend_close(fd);
            return setattr_err();
        }
    }

    status = set_object_time(path, fd, new);
    res = backend_close(fd);
    if (status != NFS3_OK)
        return status;
    if (res == -1) {
        /* error on close probably means attributes didn't make it */
        return NFS3ERR_IO;
    }

    return NFS3_OK;
}

/*
 * deduce mode from given settable attributes
 * default to rwxrwxr-x if no mode given
 */
mode_t create_mode(sattr3 new)
{
    if (new.mode.set_it == TRUE)
        return new.mode.set_mode3_u.mode;
    else
        return S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IWGRP | S_IXGRP |
               S_IROTH | S_IXOTH;
}

/*
 * validate creation attributes; timestamps are applied after creation
 */
nfsstat3 atomic_attr(sattr3 attr)
{
    if ((attr.uid.set_it == TRUE &&
         (uid_t)mangle_uid(attr.uid.set_uid3_u.uid) != backend_geteuid()) ||
        (attr.gid.set_it == TRUE &&
         (gid_t)mangle_gid(attr.gid.set_gid3_u.gid) != backend_getegid()) ||
        (attr.size.set_it == TRUE && attr.size.set_size3_u.size != 0))
        return NFS3ERR_INVAL;
    else
        return check_time(attr);
}

/*
 * generate a hash based on directory contents
 */
static uint32 directory_hash(const char *path)
{
    backend_dirstream *search;
    struct dirent *this;
    uint32 hval = 0;

    search = backend_opendir(path);
    if (!search) {
        return 0;
    }

    hval = fnv1a_32("");
    while ((this = backend_readdir(search)) != NULL) {
        hval = fnv1a_32_update(this->d_name, hval);
    }

    backend_closedir(search);
    return hval;
}

struct bad_dir_entry {
    char *path;
    uint32_t hash;
    time_t time;
    time_t last_used;
};

#define BAD_DIR_CACHE_SIZE 256
static struct bad_dir_entry bad_dir_cache[BAD_DIR_CACHE_SIZE];

/*
 * returns a free bad dir cache entry, picking the least recently used
 * one if necessary
 */
static struct bad_dir_entry* get_free_bad_dir_entry(void)
{
    int best;

    best = 0;
    for (int i = 0; i < BAD_DIR_CACHE_SIZE; i++) {
        if (bad_dir_cache[i].path == NULL) {
            best = i;
            break;
        }

        if (bad_dir_cache[i].last_used < bad_dir_cache[best].last_used)
            best = i;
    }

    free(bad_dir_cache[best].path);
    bad_dir_cache[best].path = NULL;

    return &bad_dir_cache[best];
}

/*
 * returns a matching bad dir cache entry, or a new one if necessary
 */
static struct bad_dir_entry* find_bad_dir_entry(const char *path)
{
    struct bad_dir_entry *new_entry;

    for (int i = 0; i < BAD_DIR_CACHE_SIZE; i++) {
        if (bad_dir_cache[i].path == NULL)
            continue;

        if (strcmp(path, bad_dir_cache[i].path) == 0) {
            bad_dir_cache[i].last_used = time(NULL);
            return &bad_dir_cache[i];
        }
    }

    new_entry = get_free_bad_dir_entry();

    new_entry->path = strdup(path);
    new_entry->hash = 0;
    new_entry->time = 0;
    new_entry->last_used = time(NULL);

    return new_entry;
}

/*
 * adjust mtime/ctime for broken directories (happens with FAT)
 */
void fix_dir_times(const char *path, backend_statstruct *buf)
{
    struct bad_dir_entry *entry;
    uint32 hash;

    if (!S_ISDIR(buf->st_mode))
        return;
    if ((buf->st_mtime != 0) && (buf->st_ctime != 0))
        return;

    entry = find_bad_dir_entry(path);

    hash = directory_hash(path);
    if (hash != entry->hash) {
        entry->hash = hash;
        entry->time = time(NULL);
    }

    buf->st_mtime = entry->time;
    buf->st_ctime = entry->time;
}
