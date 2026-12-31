
/*
 * UNFS3 filehandle cache
 * (C) 2004
 * see file LICENSE for license details
 */

#include "config.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <rpc/rpc.h>
#ifndef WIN32
#include <syslog.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "nfs.h"
#include "fh.h"
#include "locate.h"
#include "fh_cache.h"
#include "mount.h"
#include "daemon.h"
#include "attr.h"
#include "Config/exports.h"
#include "backend.h"

struct cache_entry {
    uint32 dev;
    uint64 ino;
    struct cache_entry *next;
    struct cache_entry *older, *newer;
    char path[];
};

static struct cache_entry **buckets;
static struct cache_entry lru;
static int capacity;

/* statistics */
int fh_cache_max = 0;
unsigned long long fh_cache_use = 0;
unsigned long long fh_cache_hit = 0;

void fh_cache_init(int entries)
{
    capacity = entries;
    buckets = calloc(capacity, sizeof(*buckets));
    if (!buckets) {
        logmsg(LOG_CRIT, "Cannot allocate filehandle cache");
        exit(1);
    }
    lru.older = lru.newer = &lru;
}

/* Return the link to a matching entry or the end of its bucket. */
static struct cache_entry **find_entry(uint32 dev, uint64 ino)
{
    struct cache_entry **link = &buckets[(ino ^ (ino >> 32) ^ dev) % capacity];

    while (*link && ((*link)->dev != dev || (*link)->ino != ino))
        link = &(*link)->next;
    return link;
}

static void unlink_entry(struct cache_entry *entry)
{
    entry->older->newer = entry->newer;
    entry->newer->older = entry->older;
}

static void insert_before(struct cache_entry *entry, struct cache_entry *next)
{
    entry->older = next->older;
    entry->newer = next;
    next->older->newer = entry;
    next->older = entry;
}

static void discard_entry(struct cache_entry **link)
{
    struct cache_entry *entry = *link;

    *link = entry->next;
    unlink_entry(entry);
    free(entry);
    fh_cache_max--;
}

static void cache_add(uint32 dev, uint64 ino, const char *path, int recovered)
{
    struct cache_entry **link = find_entry(dev, ino);
    struct cache_entry *entry = *link;

    if (entry && strcmp(entry->path, path) == 0) {
        unlink_entry(entry);
        insert_before(entry, &lru);
        return;
    }

    entry = malloc(sizeof(*entry) + strlen(path) + 1);
    if (!entry)
        return;

    entry->dev = dev;
    entry->ino = ino;
    strcpy(entry->path, path);
    if (*link)
        discard_entry(link);
    entry->next = *link;
    *link = entry;
    fh_cache_max++;

    if (fh_cache_max > capacity) {
        struct cache_entry *oldest = lru.newer;

        discard_entry(find_entry(oldest->dev, oldest->ino));
        /* A scan just beyond capacity must not evict every upcoming hit. */
        if (recovered) {
            insert_before(entry, lru.newer);
            return;
        }
    }
    insert_before(entry, &lru);
}

void fh_cache_add(uint32 dev, uint64 ino, const char *path)
{
    cache_add(dev, ino, path, FALSE);
}

static char *fh_cache_lookup(uint32 dev, uint64 ino)
{
    struct cache_entry **link = find_entry(dev, ino);
    struct cache_entry *entry = *link;
    backend_statstruct buf;

    if (!entry)
        return NULL;

    if (backend_lstat(entry->path, &buf) == -1 ||
        buf.st_dev != dev || buf.st_ino != ino) {
        discard_entry(link);
        return NULL;
    }

    unlink_entry(entry);
    insert_before(entry, &lru);
    fix_dir_times(entry->path, &buf);
    st_cache_valid = TRUE;
    st_cache = buf;
    return entry->path;
}

/*
 * update a fh inode cache for an operation like rename
 */
void fh_cache_update(nfs_fh3 fh, char *path)
{
    unfs3_fh_t *obj = (void *) fh.data.data_val;
    backend_statstruct buf;

    if (backend_lstat(path, &buf) != -1) {
        fh_cache_add(obj->dev, buf.st_ino, path);
    }
}

/*
 * resolve a filename into a path
 * cache-using wrapper for fh_decomp_raw
 */
char *fh_decomp(nfs_fh3 fh)
{
    /* RENAME and LINK need two paths to survive cache replacements. */
    static char paths[2][NFS_MAXPATHLEN];
    static unsigned int slot;
    char *result;
    unfs3_fh_t obj = fh_decode(&fh);

    if (!nfh_valid(fh)) {
        st_cache_valid = FALSE;
        return NULL;
    }

    /* Does the fsid match some static fsid? */
    if ((result = export_point_from_fsid(obj.dev)) != NULL) {
        if (obj.ino == 0x1) {
            /* This FH refers to the export point itself */
            /* Need to fill stat cache */
            st_cache_valid = TRUE;

            if (backend_lstat(result, &st_cache) == -1) {
                /* export point does not exist. This probably means that we
                   are using autofs and no media is inserted. Fill stat cache
                   with dummy information */
                st_cache.st_mode = S_IFDIR | S_IRWXU | S_IRWXG | S_IRWXO;
                st_cache.st_nlink = 2;
                st_cache.st_uid = 0;
                st_cache.st_gid = 0;
                st_cache.st_rdev = 0;
                st_cache.st_size = 4096;
                st_cache.st_blksize = 512;
                st_cache.st_blocks = 8;
                st_cache.st_atime = 0;
                st_cache.st_mtime = 0;
                st_cache.st_ctime = 0;
            } else {
                /* Stat was OK, but make sure the values are sane. Supermount
                   returns insane values when no media is inserted, for
                   example. */
                if (st_cache.st_nlink == 0)
                    st_cache.st_nlink = 1;
                if (st_cache.st_size == 0)
                    st_cache.st_size = 4096;
                if (st_cache.st_blksize == 0)
                    st_cache.st_blksize = 512;
                if (st_cache.st_blocks == 0)
                    st_cache.st_blocks = 8;
                fix_dir_times(result, &st_cache);
            }

            st_cache.st_dev = obj.dev;
            st_cache.st_ino = 0x1;
            return result;
        }
    }

    /* try lookup in cache, increase cache usage counter */
    result = fh_cache_lookup(obj.dev, obj.ino);
    fh_cache_use++;

    if (!result) {
        /* not found, resolve the hard way */
        result = fh_decomp_raw(&obj);

        /* if still not found, do full recursive search) */
        if (!result)
            result = backend_locate_file(obj.dev, obj.ino);

        if (result)
            /* add to cache for later use if resolution ok */
            cache_add(obj.dev, obj.ino, result, TRUE);
        else
            /* could not resolve in any way */
            st_cache_valid = FALSE;
    } else
        /* found, update cache hit statistic */
        fh_cache_hit++;

    if (!result)
        return NULL;
    slot ^= 1;
    return strcpy(paths[slot], result);
}

/*
 * compose a filehandle for a path
 * cache-using wrapper for fh_comp_raw
 * exports_options must be called before
 */
unfs3_fh_t fh_comp(const char *path, struct svc_req * rqstp, int need_dir)
{
    unfs3_fh_t res;

    res = fh_comp_raw(path, rqstp, need_dir);
    if (fh_valid(res))
        /* add to cache for later use */
        fh_cache_add(res.dev, res.ino, path);

    res.pwhash = export_password_hash;
    return res;
}

/*
 * return pointer to composed filehandle
 * wrapper for fh_comp
 */
unfs3_fh_t *fh_comp_ptr(const char *path, struct svc_req * rqstp,
                        int need_dir)
{
    static unfs3_fh_t res;

    res = fh_comp(path, rqstp, need_dir);
    if (fh_valid(res))
        return &res;
    else
        return NULL;
}
