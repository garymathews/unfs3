# UNFS3, a User-Space NFSv3 Server

(C) 2003-2025, various authors

UNFS3 is a user-space implementation of the NFSv3 server
specification.

UNFS3 supports all NFSv3 procedures. READDIRPLUS returns attributes and
file handles alongside directory entries. Cluster mode uses READDIR and
LOOKUP so client-specific file names are resolved correctly.

See the unfsd(8) manpage for restrictions imposed on NFS
operations (section RESTRICTIONS) and for possible races
with local file system activity (section BUGS).

It is not possible to export to netgroups or wildcard hostnames
via /etc/exports, all other addressing methods should work. The
following options are recognized in the exports file: ro, rw,
root_squash, all_squash, no_root_squash, no_all_squash, create_mode_0777,
create_mode_0666, create_mode_0664, create_mode_0644. If other options
are present, they are ignored.

Add `create_mode_0777`, `create_mode_0666`, `create_mode_0664`, or
`create_mode_0644` to a writable export to set the corresponding minimum
mode for new regular files. Each option sets a minimum of `0777` for new
directories. Requested mode bits are preserved, subject to the
filesystem's normal creation rules. If multiple creation mode options are
specified, the last one takes effect. For example,
`/share 192.0.2.10(rw,create_mode_0666)`.

UNFS3 can be used to (re-)export part of an AFS network filesystem.
Because AFS does not simulate inodes particularly well, configuring the
source with --enable-afs is recommended in this scenario.

Cluster extensions compatible to the older ClusterNFS project
are supported when the source is configured with --enable-cluster.


## Supported systems

unfs3 is developed and tested on Linux, but should also compile
and run on other Unix systems. In the past, versions of unfs3
have been successfully tested on NetBSD, FreeBSD, Solaris, AIX,
Irix, and Mac OS X. There is also some support for running on
Windows, see doc/README.win for details.

Releases are tested by trying to compile them on Linux, macOS and
Windows.

If unfs3 doesn't build or work on a Unix system, a problem
report is appreciated.


## Building from source

You will need gcc, lex (flex), yacc (bison), and libtirpc to compile
UNFS3.

    ./bootstrap   # (only when building from git)
    ./configure
    make
    make install

Please read the manpage for information about command-line
options.

    man 8 unfsd

If you decide to modify the code yourself, you can run

    make dep

to append dependency information to the Makefile, so that make
knows which files depend on each other and recompiles all the
necessary files on changes.


## Building and testing in Docker

The Docker image contains the Debian 13 compiler toolchain, built server,
installed binaries and manuals, and protocol regression tests. Building the
image runs the tests as an unprivileged user. No privileged container,
rpcbind service, kernel NFS mount, or published ports are needed.

    docker build -t unfs3-build:local .
    docker run --rm unfs3-build:local

The default platform follows the Docker host. For an amd64 Proxmox container
when building on an ARM Mac, select the target explicitly:

    docker build --platform linux/amd64 -t unfs3-build:amd64 .

To extract the installed build without running an NFS service:

    docker create --name unfs3-artifacts unfs3-build:amd64
    docker cp unfs3-artifacts:/home/builder/unfs3/. ./unfs3-install
    docker rm unfs3-artifacts

The extracted binary needs the matching architecture and libtirpc runtime
libraries on the destination. The image is a build/test environment; it
does not automatically replace a running server.

## Timestamp regression tests

After a native build, run `make check` as a non-root user. The tests launch
an isolated single-user server bound to loopback with dynamically selected
high ports and portmapper registration disabled. They reconstruct a Windows
NFSv3 CREATE request with client-specified timestamps and check the reply,
filesystem metadata, and subsequent WRITE/READ operations. They also cover
creation modes, SETATTR guards, directories, symlinks, FIFOs and sockets,
permissions, read-only exports, and verifier replay across a daemon restart.
On Linux, a test-only preload library injects a timestamp syscall failure
to check errors after creation. It is never installed with the server.

The macOS runtime job uses Intel: stock libtirpc's variadic XDR callbacks
are incompatible with fixed-argument encoders on the Apple ARM64 ABI.
The ARM macOS job retains build coverage; Linux ARM64 runtime tests run
in Docker on Apple Silicon.

Unix backends with `futimens` and `utimensat` preserve nanoseconds; older
backends use their available precision. The AFS stat wrapper reports whole
seconds. Windows timestamps use the filesystem's precision (up to 100 ns).
FSINFO's advertised timestamp interval remains conservative because an
exported filesystem may be coarser than its host's timestamp API.

For final Windows-client validation against the rebuilt Linux server,
mount with `mount.exe -o nolock \\SERVER\shared Z:`. Create files and
folders, write and read their contents, and copy a file while preserving
its modification time. Confirm the CREATE reply succeeds in a packet
capture. Verify requested creation timestamps before subsequent writes,
which normally change modification time. Keep the existing service user,
ID mapping, exports, and mount permissions when replacing the binary.
