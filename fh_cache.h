/*
 * UNFS3 filehandle cache
 * (C) 2003, Pascal Schmidt
 * see file LICENSE for license details
 */

#ifndef UNFS3_FH_CACHE_H
#define UNFS3_FH_CACHE_H

/* statistics */
extern int fh_cache_max;
extern unsigned long long fh_cache_use;
extern unsigned long long fh_cache_hit;

void fh_cache_init(int entries);

char *fh_decomp(const unfs3_fh_t *obj);
unfs3_fh_t fh_comp(const char *path, struct svc_req *rqstp, int need_dir);
unfs3_fh_t *fh_comp_ptr(const char *path, struct svc_req *rqstp, int need_dir);

void fh_cache_add(uint32 dev, uint64 ino, const char *path);
void fh_cache_update(const unfs3_fh_t *fh, char *path);

#endif
