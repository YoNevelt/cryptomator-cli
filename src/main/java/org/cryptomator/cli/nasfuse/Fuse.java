package org.cryptomator.cli.nasfuse;

/**
 * Constants of the Linux FUSE kernel protocol (include/uapi/linux/fuse.h), protocol version 7.x.
 * <p>
 * Only what {@link FuseSession} needs. The structures are read and written field by field in the CPU's own byte order,
 * as the kernel expects.
 */
final class Fuse {

    private Fuse() {
    }

    static final int KERNEL_VERSION = 7;
    /** Highest minor version this implementation speaks (Linux 4.14, as on WD My Cloud OS 5). Newer kernels adapt to it. */
    static final int KERNEL_MINOR_VERSION = 26;

    static final int IN_HEADER_SIZE = 40;
    static final int OUT_HEADER_SIZE = 16;
    static final int ATTR_SIZE = 88;
    static final int ENTRY_OUT_SIZE = 40 + ATTR_SIZE;
    static final int ATTR_OUT_SIZE = 16 + ATTR_SIZE;
    static final int OPEN_OUT_SIZE = 16;
    static final int WRITE_OUT_SIZE = 8;
    static final int STATFS_OUT_SIZE = 80;
    static final int INIT_OUT_SIZE = 64;
    static final int INIT_OUT_SIZE_COMPAT = 24; // minor < 23
    static final int DIRENT_HEADER_SIZE = 24;

    static final int MAX_WRITE = 128 * 1024;
    /** The kernel needs room for the largest request: a write of MAX_WRITE plus its headers. */
    static final int READ_BUFFER_SIZE = MAX_WRITE + 4096;

    // opcodes
    static final int LOOKUP = 1;
    static final int FORGET = 2;
    static final int GETATTR = 3;
    static final int SETATTR = 4;
    static final int READLINK = 5;
    static final int SYMLINK = 6;
    static final int MKNOD = 8;
    static final int MKDIR = 9;
    static final int UNLINK = 10;
    static final int RMDIR = 11;
    static final int RENAME = 12;
    static final int LINK = 13;
    static final int OPEN = 14;
    static final int READ = 15;
    static final int WRITE = 16;
    static final int STATFS = 17;
    static final int RELEASE = 18;
    static final int FSYNC = 20;
    static final int SETXATTR = 21;
    static final int GETXATTR = 22;
    static final int LISTXATTR = 23;
    static final int REMOVEXATTR = 24;
    static final int FLUSH = 25;
    static final int INIT = 26;
    static final int OPENDIR = 27;
    static final int READDIR = 28;
    static final int RELEASEDIR = 29;
    static final int FSYNCDIR = 30;
    static final int ACCESS = 34;
    static final int CREATE = 35;
    static final int INTERRUPT = 36;
    static final int DESTROY = 38;
    static final int BATCH_FORGET = 42;
    static final int RENAME2 = 45;

    // INIT flags
    static final int FUSE_ASYNC_READ = 1;
    static final int FUSE_BIG_WRITES = 1 << 5;
    static final int FUSE_AUTO_INVAL_DATA = 1 << 12;
    static final int FUSE_PARALLEL_DIROPS = 1 << 18;

    // SETATTR valid bits
    static final int FATTR_MODE = 1;
    static final int FATTR_UID = 1 << 1;
    static final int FATTR_GID = 1 << 2;
    static final int FATTR_SIZE = 1 << 3;
    static final int FATTR_ATIME = 1 << 4;
    static final int FATTR_MTIME = 1 << 5;
    static final int FATTR_FH = 1 << 6;
    static final int FATTR_ATIME_NOW = 1 << 7;
    static final int FATTR_MTIME_NOW = 1 << 8;

    // open(2) flags - the same values on x86 and ARM Linux
    static final int O_ACCMODE = 3;
    static final int O_WRONLY = 1;
    static final int O_RDWR = 2;
    static final int O_EXCL = 0200;
    static final int O_TRUNC = 01000;

    // rename2 flags
    static final int RENAME_NOREPLACE = 1;

    // file types (st_mode)
    static final int S_IFDIR = 0040000;
    static final int S_IFREG = 0100000;
    static final int S_IFLNK = 0120000;
    static final int S_IFMT = 0170000;

    // dirent types
    static final int DT_UNKNOWN = 0;

    // access(2) mask
    static final int W_OK = 2;

    // errno values - the same on x86 and ARM Linux
    static final int EPERM = 1;
    static final int ENOENT = 2;
    static final int EIO = 5;
    static final int EBADF = 9;
    static final int EACCES = 13;
    static final int EEXIST = 17;
    static final int ENOTDIR = 20;
    static final int EISDIR = 21;
    static final int EINVAL = 22;
    static final int EROFS = 30;
    static final int ENAMETOOLONG = 36;
    static final int ENOSYS = 38;
    static final int ENOTEMPTY = 39;
    static final int EOPNOTSUPP = 95;
}
