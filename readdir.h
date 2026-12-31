/*
 * UNFS3 readdir routine
 * (C) 2003, Pascal Schmidt
 * see file LICENSE for license details
 */

#ifndef UNFS3_READDIR_H
#define UNFS3_READDIR_H

#define READDIR_TCP_SIZE 32768
#define READDIR_UDP_SIZE 4096

nfsstat3 read_dir(const char *path, const unfs3_fh_t *parent,
                  const READDIRPLUS3args *args, struct svc_req *req,
                  dirlist3 *plain, dirlistplus3 *plus);

#endif
