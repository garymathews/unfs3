/* NFSv3 creation regression tests against a real, unprivileged daemon. */
#include "config.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <rpc/rpc.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include "nfs.h"
#include "mount.h"
#include "xdr.h"

struct object {
    char bytes[64];
    nfs_fh3 handle;
    fattr3 attributes;
};

static CLIENT *nfs;
static struct object root;
static pid_t daemon_pid;
static char directory[] = "/tmp/unfs3-times.XXXXXX";
static char export_path[sizeof(directory) + sizeof("/share")], log_path[PATH_MAX];
static char daemon_path[PATH_MAX], preload_path[PATH_MAX];
static unsigned short nfs_port, mount_port;
static int passed, failed = 1;

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(1); \
    } \
    passed++; \
} while (0)

static int remove_entry(const char *path, const struct stat *st, int type,
                        struct FTW *walk)
{
    (void)st;
    (void)type;
    (void)walk;
    return remove(path);
}

static void cleanup(void)
{
    FILE *log;
    int c;

    if (daemon_pid > 0) {
        kill(daemon_pid, SIGTERM);
        waitpid(daemon_pid, NULL, 0);
    }
    if (failed && (log = fopen(log_path, "r"))) {
        while ((c = fgetc(log)) != EOF)
            fputc(c, stderr);
        fclose(log);
    }
    if (nfs) {
        auth_destroy(nfs->cl_auth);
        clnt_destroy(nfs);
    }
    nftw(directory, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

static unsigned short free_port(void)
{
    struct sockaddr_in addr = {0};
    socklen_t len = sizeof(addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    unsigned short port;

    CHECK(fd >= 0);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static CLIENT *connect_rpc(unsigned short port, unsigned long program)
{
    struct sockaddr_in addr = {0};
    CLIENT *client;
    struct netbuf address;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    CHECK(fd >= 0);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    address.maxlen = address.len = sizeof(addr);
    address.buf = &addr;
    client = clnt_vc_create(fd, &address, program, 3, 0, 0);
    if (!client)
        clnt_pcreateerror("connect_rpc");
    CHECK(client != NULL);
    CHECK(clnt_control(client, CLSET_FD_CLOSE, NULL));
    client->cl_auth = authunix_create("windows", (uid_t)-2, (gid_t)-2, 0, NULL);
    CHECK(client->cl_auth != NULL);
    return client;
}

static void call(CLIENT *client, unsigned long proc, xdrproc_t encode, void *args,
                 xdrproc_t decode, void *result)
{
    struct timeval timeout = {3, 0};
    enum clnt_stat status = clnt_call(client, proc, encode, args, decode,
                                      result, timeout);
    if (status != RPC_SUCCESS) {
        fprintf(stderr, "RPC procedure %lu failed after %d checks: ", proc, passed);
        clnt_perror(client, "RPC");
    }
    CHECK(status == RPC_SUCCESS);
}

#define CALL(proc, argtype, args, restype, result) \
    call(nfs, proc, (xdrproc_t)xdr_##argtype, args, \
         (xdrproc_t)xdr_##restype, result)
#define FREE(type, result) xdr_free((xdrproc_t)xdr_##type, (char *)(result))

static void save_object(struct object *obj, nfs_fh3 handle, post_op_attr attr)
{
    CHECK(handle.data.data_len <= sizeof(obj->bytes));
    memcpy(obj->bytes, handle.data.data_val, handle.data.data_len);
    obj->handle.data.data_len = handle.data.data_len;
    obj->handle.data.data_val = obj->bytes;
    CHECK(attr.attributes_follow);
    obj->attributes = attr.post_op_attr_u.attributes;
}

static void mount_export(const char *path, struct object *obj)
{
    CLIENT *mount = connect_rpc(mount_port, MOUNTPROG);
    mountres3 res = {0};
    dirpath arg = (char *)path;
    fhandle3 *fh;

    call(mount, MOUNTPROC_MNT, (xdrproc_t)xdr_dirpath, &arg,
         (xdrproc_t)xdr_mountres3, &res);
    CHECK(res.fhs_status == MNT3_OK);
    fh = &res.mountres3_u.mountinfo.fhandle;
    CHECK(fh->fhandle3_len <= sizeof(obj->bytes));
    memcpy(obj->bytes, fh->fhandle3_val, fh->fhandle3_len);
    obj->handle.data.data_len = fh->fhandle3_len;
    obj->handle.data.data_val = obj->bytes;
    FREE(mountres3, &res);
    auth_destroy(mount->cl_auth);
    clnt_destroy(mount);
}

static void start_daemon(void)
{
    char exports[PATH_MAX], nport[16], mport[16];
    struct sockaddr_in addr = {0};
    int i, fd, connected = 0;

    snprintf(exports, sizeof(exports), "%s/exports", directory);
    snprintf(nport, sizeof(nport), "%u", nfs_port);
    snprintf(mport, sizeof(mport), "%u", mount_port);
    daemon_pid = fork();
    CHECK(daemon_pid >= 0);
    if (daemon_pid == 0) {
        fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd < 0)
            _exit(1);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        close(fd);
        if (*preload_path)
            setenv("LD_PRELOAD", preload_path, 1);
        execl(daemon_path, daemon_path, "-d", "-s", "-t", "-p", "-l",
              "127.0.0.1", "-n", nport, "-m", mport, "-e", exports, NULL);
        _exit(1);
    }
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(mount_port);
    for (i = 0; i < 300; i++) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        connected = connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0;
        close(fd);
        if (connected)
            break;
        usleep(10000);
    }
    CHECK(connected);
    nfs = connect_rpc(nfs_port, NFS3_PROGRAM);
    mount_export(export_path, &root);
}

static struct stat disk_stat(const char *name)
{
    char path[PATH_MAX];
    struct stat st;

    CHECK(snprintf(path, sizeof(path), "%s/%s", export_path, name) < (int)sizeof(path));
    CHECK(lstat(path, &st) == 0);
    return st;
}

static long disk_nsec(struct stat st, int field)
{
#if defined(__APPLE__)
    return field == 0 ? st.st_atimespec.tv_nsec :
           field == 1 ? st.st_mtimespec.tv_nsec : st.st_ctimespec.tv_nsec;
#elif HAVE_STRUCT_STAT_ST_ATIM_TV_NSEC
    return field == 0 ? st.st_atim.tv_nsec :
           field == 1 ? st.st_mtim.tv_nsec : st.st_ctim.tv_nsec;
#else
    (void)st;
    (void)field;
    return 0;
#endif
}

static void same_time(nfstime3 actual, unsigned long seconds, long nseconds)
{
    CHECK(actual.seconds == seconds);
    CHECK(actual.nseconds == (unsigned long)nseconds);
}

static fattr3 getattr(struct object *obj)
{
    GETATTR3args arg = {obj->handle};
    GETATTR3res res = {0};

    CALL(NFSPROC3_GETATTR, GETATTR3args, &arg, GETATTR3res, &res);
    CHECK(res.status == NFS3_OK);
    return res.GETATTR3res_u.resok.obj_attributes;
}

static sattr3 client_times(void)
{
    sattr3 attr = {0};

    attr.mode.set_it = TRUE;
    attr.mode.set_mode3_u.mode = 0755;
    attr.size.set_it = TRUE;
    attr.atime.set_it = SET_TO_CLIENT_TIME;
    attr.atime.set_atime_u.atime.seconds = 1793123108;
    attr.atime.set_atime_u.atime.nseconds = 906574800;
    attr.mtime.set_it = SET_TO_CLIENT_TIME;
    attr.mtime.set_mtime_u.mtime = attr.atime.set_atime_u.atime;
    return attr;
}

/* Expected protocol precision on the platform being exercised. */
static unsigned long stored_nsec(unsigned long nseconds)
{
#if HAVE_FUTIMENS && HAVE_UTIMENSAT
    return nseconds;
#else
    return nseconds / 1000 * 1000;
#endif
}

static void verify_times(const char *name, struct object *obj, sattr3 attr)
{
    struct stat st = disk_stat(name);
    fattr3 remote = getattr(obj);

    if (attr.atime.set_it == SET_TO_CLIENT_TIME) {
        same_time(remote.atime, attr.atime.set_atime_u.atime.seconds,
                  stored_nsec(attr.atime.set_atime_u.atime.nseconds));
    }
    if (attr.mtime.set_it == SET_TO_CLIENT_TIME) {
        same_time(remote.mtime, attr.mtime.set_mtime_u.mtime.seconds,
                  stored_nsec(attr.mtime.set_mtime_u.mtime.nseconds));
    }
    same_time(remote.atime, st.st_atime, disk_nsec(st, 0));
    same_time(remote.mtime, st.st_mtime, disk_nsec(st, 1));
    same_time(remote.ctime, st.st_ctime, disk_nsec(st, 2));
}

static nfsstat3 create(const char *name, createmode3 mode, sattr3 attr,
                       struct object *obj, unsigned char verifier)
{
    CREATE3args arg = {0};
    CREATE3res res = {0};
    struct stat before = disk_stat(".");
    nfsstat3 status;
    wcc_data wcc;

    arg.where.dir = root.handle;
    arg.where.name = (char *)name;
    arg.how.mode = mode;
    if (mode == EXCLUSIVE)
        memset(arg.how.createhow3_u.verf, verifier, sizeof(createverf3));
    else
        arg.how.createhow3_u.obj_attributes = attr;
    CALL(NFSPROC3_CREATE, CREATE3args, &arg, CREATE3res, &res);
    status = res.status;
    wcc = status == NFS3_OK ? res.CREATE3res_u.resok.dir_wcc :
          res.CREATE3res_u.resfail.dir_wcc;
    CHECK(wcc.before.attributes_follow);
    CHECK(wcc.after.attributes_follow);
    if (status == NFS3_OK) {
        same_time(wcc.before.pre_op_attr_u.attributes.mtime,
                  before.st_mtime, disk_nsec(before, 1));
        same_time(wcc.before.pre_op_attr_u.attributes.ctime,
                  before.st_ctime, disk_nsec(before, 2));
        CHECK(res.CREATE3res_u.resok.obj.handle_follows);
        save_object(obj, res.CREATE3res_u.resok.obj.post_op_fh3_u.handle,
                    res.CREATE3res_u.resok.obj_attributes);
    }
    FREE(CREATE3res, &res);
    return status;
}

static void test_blocked_file_name(char *blocked, char *allowed)
{
    struct object obj;
    sattr3 attr = {0};
    RENAME3args rename = {{root.handle, allowed}, {root.handle, blocked}};
    RENAME3res renamed = {0};
    LOOKUP3args lookup = {{root.handle, blocked}};
    LOOKUP3res looked_up = {0};
    WRITE3args write = {0};
    WRITE3res written = {0};
    SETATTR3args setattr = {0};
    SETATTR3res changed = {0};
    REMOVE3args remove = {{root.handle, blocked}};
    REMOVE3res removed = {0};
    char path[PATH_MAX];
    char contents[] = "data";
    int fd;

    CHECK(create(blocked, UNCHECKED, attr, &obj, 0) == NFS3ERR_ACCES);
    CHECK(create(allowed, UNCHECKED, attr, &obj, 0) == NFS3_OK);
    CALL(NFSPROC3_RENAME, RENAME3args, &rename, RENAME3res, &renamed);
    CHECK(renamed.status == NFS3ERR_ACCES);
    CHECK(S_ISREG(disk_stat(allowed).st_mode));
    snprintf(path, sizeof(path), "%s/%s", export_path, blocked);
    CHECK(lstat(path, &(struct stat){0}) == -1 && errno == ENOENT);

    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    CHECK(pwrite(fd, contents, sizeof(contents), 0) == sizeof(contents));
    CHECK(close(fd) == 0);
    CALL(NFSPROC3_LOOKUP, LOOKUP3args, &lookup, LOOKUP3res, &looked_up);
    CHECK(looked_up.status == NFS3_OK);
    write.file = looked_up.LOOKUP3res_u.resok.object;
    write.count = write.data.data_len = sizeof(contents);
    write.offset = sizeof(contents);
    write.stable = FILE_SYNC;
    write.data.data_val = contents;
    CALL(NFSPROC3_WRITE, WRITE3args, &write, WRITE3res, &written);
    CHECK(written.status == NFS3ERR_ACCES);
    setattr.object = write.file;
    setattr.new_attributes.size.set_it = TRUE;
    CALL(NFSPROC3_SETATTR, SETATTR3args, &setattr, SETATTR3res, &changed);
    CHECK(changed.status == NFS3ERR_ACCES);
    CHECK(disk_stat(blocked).st_size == sizeof(contents));
    FREE(LOOKUP3res, &looked_up);

    CALL(NFSPROC3_REMOVE, REMOVE3args, &remove, REMOVE3res, &removed);
    CHECK(removed.status == NFS3_OK);
    CHECK(lstat(path, &(struct stat){0}) == -1 && errno == ENOENT);
}

static void test_windows(void)
{
    struct object obj;
    sattr3 attr = client_times();
    WRITE3args write = {0};
    WRITE3res written = {0};
    READ3args read = {0};
    READ3res data = {0};
    char message[] = "NFS write test";
    struct stat st;

    CHECK(create("windows", UNCHECKED, attr, &obj, 0) == NFS3_OK);
    same_time(obj.attributes.atime, 1793123108, stored_nsec(906574800));
    same_time(obj.attributes.mtime, 1793123108, stored_nsec(906574800));
    verify_times("windows", &obj, attr);
    st = disk_stat("windows");
    CHECK(st.st_uid == getuid() && st.st_gid == disk_stat(".").st_gid);
    CHECK((st.st_mode & 0777) == 0755);
    write.file = obj.handle;
    write.count = sizeof(message) - 1;
    write.stable = FILE_SYNC;
    write.data.data_len = sizeof(message) - 1;
    write.data.data_val = message;
    CALL(NFSPROC3_WRITE, WRITE3args, &write, WRITE3res, &written);
    CHECK(written.status == NFS3_OK);
    CHECK(written.WRITE3res_u.resok.count == sizeof(message) - 1);
    read.file = obj.handle;
    read.count = sizeof(message);
    CALL(NFSPROC3_READ, READ3args, &read, READ3res, &data);
    CHECK(data.status == NFS3_OK);
    CHECK(data.READ3res_u.resok.data.data_len == sizeof(message) - 1);
    CHECK(memcmp(data.READ3res_u.resok.data.data_val, message, sizeof(message) - 1) == 0);
    FREE(READ3res, &data);
    attr.size.set_it = FALSE;
    CHECK(create("windows", UNCHECKED, attr, &obj, 0) == NFS3_OK);
    st = disk_stat("windows");
    CHECK(st.st_size == sizeof(message) - 1);
    verify_times("windows", &obj, attr);
    attr.mtime.set_mtime_u.mtime.seconds++;
    CHECK(create("windows", GUARDED, attr, &obj, 0) == NFS3ERR_EXIST);
    st = disk_stat("windows");
    CHECK(st.st_size == sizeof(message) - 1 && st.st_mtime == 1793123108);
    attr.size.set_it = TRUE;
    CHECK(create("windows", UNCHECKED, attr, &obj, 0) == NFS3_OK);
    CHECK(disk_stat("windows").st_size == 0);
}

static void test_selectors(void)
{
    struct object obj;
    sattr3 attr = client_times();
    char name[32];
    int a, m;

    for (a = 0; a < 3; a++) {
        for (m = 0; m < 3; m++) {
            time_t before = time(NULL);
            fattr3 actual;
            attr.atime.set_it = a;
            attr.mtime.set_it = m;
            snprintf(name, sizeof(name), "selectors-%d-%d", a, m);
            CHECK(create(name, UNCHECKED, attr, &obj, 0) == NFS3_OK);
            verify_times(name, &obj, attr);
            actual = getattr(&obj);
            if (a != SET_TO_CLIENT_TIME)
                CHECK(actual.atime.seconds >= before && actual.atime.seconds <= time(NULL));
            if (m != SET_TO_CLIENT_TIME)
                CHECK(actual.mtime.seconds >= before && actual.mtime.seconds <= time(NULL));
        }
    }
    attr = client_times();
    attr.mode.set_mode3_u.mode = 0;
    CHECK(create("mode-zero", UNCHECKED, attr, &obj, 0) == NFS3_OK);
    CHECK((disk_stat("mode-zero").st_mode & 0777) == 0);
    same_time(obj.attributes.mtime, 1793123108, stored_nsec(906574800));
}

static void test_setattr(void)
{
    struct object obj;
    sattr3 attr = client_times();
    SETATTR3args arg = {0};
    SETATTR3res res = {0};
    fattr3 before, actual;

    CHECK(create("setattr", UNCHECKED, attr, &obj, 0) == NFS3_OK);
    arg.object = obj.handle;
    arg.new_attributes.mtime = attr.mtime;
    arg.new_attributes.mtime.set_mtime_u.mtime.nseconds = 123456789;
    CALL(NFSPROC3_SETATTR, SETATTR3args, &arg, SETATTR3res, &res);
    CHECK(res.status == NFS3_OK);
    actual = getattr(&obj);
    same_time(actual.atime, 1793123108, stored_nsec(906574800));
    same_time(actual.mtime, 1793123108, stored_nsec(123456789));
    same_time(res.SETATTR3res_u.resok.obj_wcc.after.post_op_attr_u.attributes.mtime,
              1793123108, stored_nsec(123456789));
    before = actual;
    memset(&arg.new_attributes, 0, sizeof(arg.new_attributes));
    arg.new_attributes.atime.set_it = SET_TO_SERVER_TIME;
    CALL(NFSPROC3_SETATTR, SETATTR3args, &arg, SETATTR3res, &res);
    CHECK(res.status == NFS3_OK);
    actual = getattr(&obj);
    CHECK(actual.atime.seconds >= (unsigned long)time(NULL) - 1);
    same_time(actual.mtime, before.mtime.seconds, before.mtime.nseconds);
    arg.guard.check = TRUE;
    arg.guard.sattrguard3_u.obj_ctime = actual.ctime;
    arg.guard.sattrguard3_u.obj_ctime.nseconds = (actual.ctime.nseconds + 1) % 1000000000;
    CALL(NFSPROC3_SETATTR, SETATTR3args, &arg, SETATTR3res, &res);
    CHECK(res.status == NFS3ERR_NOT_SYNC);
    arg.guard.sattrguard3_u.obj_ctime = actual.ctime;
    CALL(NFSPROC3_SETATTR, SETATTR3args, &arg, SETATTR3res, &res);
    CHECK(res.status == NFS3_OK);
}

static void test_invalid(void)
{
    struct object obj;
    sattr3 attr = client_times();
    char path[PATH_MAX];
    SETATTR3args arg = {0};
    SETATTR3res res = {0};
    struct stat st;

    attr.atime.set_atime_u.atime.nseconds = 1000000000;
    CHECK(create("invalid", UNCHECKED, attr, &obj, 0) == NFS3ERR_INVAL);
    snprintf(path, sizeof(path), "%s/invalid", export_path);
    CHECK(lstat(path, &st) == -1 && errno == ENOENT);
    attr = client_times();
    attr.mtime.set_it = (time_how)3;
    CHECK(create("invalid", UNCHECKED, attr, &obj, 0) == NFS3ERR_INVAL);
    attr = client_times();
    attr.size.set_size3_u.size = 1;
    CHECK(create("invalid", UNCHECKED, attr, &obj, 0) == NFS3ERR_INVAL);
    attr = client_times();
    CHECK(create("invalid-setattr", UNCHECKED, attr, &obj, 0) == NFS3_OK);
    snprintf(path, sizeof(path), "%s/invalid-setattr", export_path);
    {
        FILE *f = fopen(path, "w");
        CHECK(f != NULL);
        CHECK(fputs("keep", f) >= 0);
        CHECK(fclose(f) == 0);
    }
    arg.object = obj.handle;
    arg.new_attributes = attr;
    arg.new_attributes.mtime.set_mtime_u.mtime.nseconds = 1000000000;
    CALL(NFSPROC3_SETATTR, SETATTR3args, &arg, SETATTR3res, &res);
    CHECK(res.status == NFS3ERR_INVAL);
    CHECK(disk_stat("invalid-setattr").st_size == 4);
}

static void test_create_mode(const char *share_name, mode_t expected)
{
    char path[PATH_MAX];
    char name[PATH_MAX];
    struct object share;
    sattr3 attr = {0};
    CREATE3args file = {0};
    CREATE3res created = {0};
    MKDIR3args dir = {0};
    MKDIR3res made = {0};

    snprintf(path, sizeof(path), "%s/%s", export_path, share_name);
    mount_export(path, &share);
    attr.mode.set_it = TRUE;
    attr.mode.set_mode3_u.mode = 0600;
    file.where = (diropargs3){share.handle, "file"};
    file.how.mode = UNCHECKED;
    file.how.createhow3_u.obj_attributes = attr;
    CALL(NFSPROC3_CREATE, CREATE3args, &file, CREATE3res, &created);
    CHECK(created.status == NFS3_OK);
    FREE(CREATE3res, &created);
    snprintf(name, sizeof(name), "%s/file", share_name);
    CHECK((disk_stat(name).st_mode & 0777) == expected);

    snprintf(path, sizeof(path), "%s/%s/file", export_path, share_name);
    CHECK(chmod(path, 0640) == 0);
    CALL(NFSPROC3_CREATE, CREATE3args, &file, CREATE3res, &created);
    CHECK(created.status == NFS3_OK);
    FREE(CREATE3res, &created);
    CHECK((disk_stat(name).st_mode & 0777) == 0640);

    file.where.name = "executable";
    file.how.createhow3_u.obj_attributes.mode.set_mode3_u.mode = 0777;
    CALL(NFSPROC3_CREATE, CREATE3args, &file, CREATE3res, &created);
    CHECK(created.status == NFS3_OK);
    FREE(CREATE3res, &created);
    snprintf(name, sizeof(name), "%s/executable", share_name);
    CHECK((disk_stat(name).st_mode & 0777) == 0777);

    dir.where = (diropargs3){share.handle, "directory"};
    dir.attributes = attr;
    CALL(NFSPROC3_MKDIR, MKDIR3args, &dir, MKDIR3res, &made);
    CHECK(made.status == NFS3_OK);
    FREE(MKDIR3res, &made);
    snprintf(name, sizeof(name), "%s/directory", share_name);
    CHECK((disk_stat(name).st_mode & 0777) == 0777);
}

static void test_other_objects(void)
{
    sattr3 attr = client_times();
    struct object obj;
    MKDIR3args mkdir_arg = {{root.handle, "directory"}, attr};
    MKDIR3res dir = {0};
    SYMLINK3args link_arg = {0};
    SYMLINK3res link = {0};
    MKNOD3args node_arg = {0};
    MKNOD3res node = {0};
    struct stat before, after;
    int type;

    attr.size.set_it = FALSE;
    mkdir_arg.attributes = attr;
    CALL(NFSPROC3_MKDIR, MKDIR3args, &mkdir_arg, MKDIR3res, &dir);
    CHECK(dir.status == NFS3_OK && dir.MKDIR3res_u.resok.obj.handle_follows);
    save_object(&obj, dir.MKDIR3res_u.resok.obj.post_op_fh3_u.handle,
                dir.MKDIR3res_u.resok.obj_attributes);
    verify_times("directory", &obj, attr);
    FREE(MKDIR3res, &dir);
    before = disk_stat("windows");
    link_arg.where.dir = root.handle;
    link_arg.where.name = "symlink";
    link_arg.symlink.symlink_attributes = attr;
    link_arg.symlink.symlink_data = "windows";
    CALL(NFSPROC3_SYMLINK, SYMLINK3args, &link_arg, SYMLINK3res, &link);
    CHECK(link.status == NFS3_OK && link.SYMLINK3res_u.resok.obj.handle_follows);
    save_object(&obj, link.SYMLINK3res_u.resok.obj.post_op_fh3_u.handle,
                link.SYMLINK3res_u.resok.obj_attributes);
    verify_times("symlink", &obj, attr);
    after = disk_stat("windows");
    CHECK(before.st_atime == after.st_atime && disk_nsec(before, 0) == disk_nsec(after, 0));
    CHECK(before.st_mtime == after.st_mtime && disk_nsec(before, 1) == disk_nsec(after, 1));
    FREE(SYMLINK3res, &link);
    for (type = 0; type < 2; type++) {
        const char *name = type ? "socket" : "fifo";
        node_arg.where.dir = root.handle;
        node_arg.where.name = (char *)name;
        node_arg.what.type = type ? NF3SOCK : NF3FIFO;
        node_arg.what.mknoddata3_u.pipe_attributes = attr;
        CALL(NFSPROC3_MKNOD, MKNOD3args, &node_arg, MKNOD3res, &node);
        CHECK(node.status == NFS3_OK && node.MKNOD3res_u.resok.obj.handle_follows);
        save_object(&obj, node.MKNOD3res_u.resok.obj.post_op_fh3_u.handle,
                    node.MKNOD3res_u.resok.obj_attributes);
        verify_times(name, &obj, attr);
        FREE(MKNOD3res, &node);
    }
}

static void test_exclusive(void)
{
    struct object obj;
    sattr3 attr = {0};
    struct stat before, after;
    SETATTR3args arg = {0};
    SETATTR3res res = {0};

    CHECK(create("exclusive", EXCLUSIVE, attr, &obj, 42) == NFS3_OK);
    before = disk_stat("exclusive");
    CHECK(create("exclusive", EXCLUSIVE, attr, &obj, 42) == NFS3_OK);
    CHECK(create("exclusive", EXCLUSIVE, attr, &obj, 43) == NFS3ERR_EXIST);
    after = disk_stat("exclusive");
    CHECK(before.st_atime == after.st_atime && before.st_mtime == after.st_mtime);
    auth_destroy(nfs->cl_auth);
    clnt_destroy(nfs);
    nfs = NULL;
    kill(daemon_pid, SIGTERM);
    CHECK(waitpid(daemon_pid, NULL, 0) == daemon_pid);
    daemon_pid = 0;
    start_daemon();
    CHECK(create("exclusive", EXCLUSIVE, attr, &obj, 42) == NFS3_OK);
    arg.object = obj.handle;
    arg.new_attributes = client_times();
    CALL(NFSPROC3_SETATTR, SETATTR3args, &arg, SETATTR3res, &res);
    CHECK(res.status == NFS3_OK);
    verify_times("exclusive", &obj, arg.new_attributes);
}

static void test_errors(void)
{
    struct object obj, readonly;
    sattr3 attr = client_times();
    CREATE3args arg = {0};
    CREATE3res res = {0};
    char path[PATH_MAX];
    struct stat st;

    snprintf(path, sizeof(path), "%s/readonly", export_path);
    mount_export(path, &readonly);
    arg.where.dir = readonly.handle;
    arg.where.name = "denied";
    arg.how.mode = UNCHECKED;
    arg.how.createhow3_u.obj_attributes = attr;
    CALL(NFSPROC3_CREATE, CREATE3args, &arg, CREATE3res, &res);
    CHECK(res.status == NFS3ERR_ROFS);
    FREE(CREATE3res, &res);
    snprintf(path, sizeof(path), "%s/locked", export_path);
    mount_export(path, &readonly);
    arg.where.dir = readonly.handle;
    arg.where.name = "denied";
    CALL(NFSPROC3_CREATE, CREATE3args, &arg, CREATE3res, &res);
    CHECK(res.status == NFS3ERR_ACCES);
    FREE(CREATE3res, &res);
    if (*preload_path) {
        attr.mtime.set_mtime_u.mtime.seconds = 1612345678;
        CHECK(create("partial", GUARDED, attr, &obj, 0) == NFS3ERR_PERM);
        st = disk_stat("partial");
        CHECK(st.st_size == 0 && st.st_mtime != 1612345678);
        CHECK(create("partial", GUARDED, client_times(), &obj, 0) == NFS3ERR_EXIST);
        {
            MKDIR3args mkdir_arg = {{root.handle, "partial-directory"}, attr};
            MKDIR3res dir = {0};
            CALL(NFSPROC3_MKDIR, MKDIR3args, &mkdir_arg, MKDIR3res, &dir);
            CHECK(dir.status == NFS3ERR_PERM);
            CHECK(dir.MKDIR3res_u.resfail.dir_wcc.before.attributes_follow);
            CHECK(dir.MKDIR3res_u.resfail.dir_wcc.after.attributes_follow);
            st = disk_stat("partial-directory");
            CHECK(S_ISDIR(st.st_mode) && st.st_mtime != 1612345678);
            FREE(MKDIR3res, &dir);
        }
    }
}

int main(int argc, char **argv)
{
    static const struct {
        const char *share;
        const char *option;
        mode_t minimum;
    } modes[] = {
        {"mode-0777", "create_mode_0777", 0777},
        {"mode-0666", "create_mode_0666", 0666},
        {"mode-0664", "create_mode_0664", 0664},
        {"mode-0644", "create_mode_0777,create_mode_0644", 0644},
    };
    char path[PATH_MAX];
    FILE *exports;

    CHECK(argc >= 2 && argc <= 3);
    CHECK(getuid() != 0);
    CHECK(realpath(argv[1], daemon_path) != NULL);
    if (argc == 3)
        CHECK(realpath(argv[2], preload_path) != NULL);
    CHECK(mkdtemp(directory) != NULL);
    snprintf(export_path, sizeof(export_path), "%s/share", directory);
    snprintf(log_path, sizeof(log_path), "%s/daemon.log", directory);
    atexit(cleanup);
    CHECK(mkdir(export_path, 0755) == 0);
    snprintf(path, sizeof(path), "%s/readonly", export_path);
    CHECK(mkdir(path, 0755) == 0);
    snprintf(path, sizeof(path), "%s/locked", export_path);
    CHECK(mkdir(path, 0555) == 0);
    snprintf(path, sizeof(path), "%s/exports", directory);
    exports = fopen(path, "w");
    CHECK(exports != NULL);
    fprintf(exports, "%s 127.0.0.1(rw,insecure)\n", export_path);
    fprintf(exports, "%s/readonly 127.0.0.1(ro,insecure)\n", export_path);
    fprintf(exports, "%s/locked 127.0.0.1(rw,insecure)\n", export_path);
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", export_path, modes[i].share);
        CHECK(mkdir(path, 0755) == 0);
        fprintf(exports, "%s 127.0.0.1(rw,insecure,%s)\n",
                path, modes[i].option);
    }
    CHECK(fclose(exports) == 0);
    nfs_port = free_port();
    do {
        mount_port = free_port();
    } while (mount_port == nfs_port);
    start_daemon();
    test_blocked_file_name("._sidecar", "normal._name");
    test_blocked_file_name(".DS_Store", ".DS_Store.backup");
    test_windows();
    test_selectors();
    test_setattr();
    test_invalid();
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++)
        test_create_mode(modes[i].share, modes[i].minimum);
    test_other_objects();
    test_exclusive();
    test_errors();
    failed = 0;
    printf("PASS: %d checks against an unprivileged NFSv3 server\n", passed);
    return 0;
}
