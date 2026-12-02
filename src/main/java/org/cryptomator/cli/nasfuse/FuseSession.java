package org.cryptomator.cli.nasfuse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.NotLinkException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.ReadOnlyFileSystemException;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Serves a directory tree (any {@link Path}, normally the root of an unlocked Cryptomator vault) through the Linux FUSE
 * kernel protocol, without libfuse.
 * <p>
 * The FUSE device must already be opened and mounted by someone else (on the NAS: the small {@code cm-mount} helper,
 * running as root). This class only reads requests from that device and writes the replies, so it works with any
 * kernel that speaks FUSE 7.x - also where libfuse 3 or jfuse are not available, such as 32-bit ARM with FUSE 2.
 * <p>
 * Every file belongs to the configured user and group; access checks are left to the programs using the mount (e.g.
 * Samba's share settings). Extended attributes, hard links and locks over the network are not supported.
 */
public final class FuseSession {

    private static final Logger LOG = LoggerFactory.getLogger(FuseSession.class);
    private static final long ROOT_ID = 1;
    private static final long TIMEOUT_SEC = 1; // how long the kernel may cache names and attributes
    private static final int BLOCK_SIZE = 4096;

    /** Options of a mount. */
    public record Options(int uid, int gid, boolean readOnly, int threads) {
    }

    private final Path root;
    private final Path storage; // for free space
    private final Options options;
    private final InputStream in;
    private final OutputStream out;
    private final ByteOrder order = ByteOrder.nativeOrder();
    private final ExecutorService workers;

    private final Object lock = new Object();
    private final Map<Long, Node> nodes = new HashMap<>();
    private final Map<String, Node> byPath = new HashMap<>();
    private final AtomicLong nextNodeId = new AtomicLong(2);
    private final Map<Long, Object> handles = new java.util.concurrent.ConcurrentHashMap<>();
    private final AtomicLong nextHandle = new AtomicLong(1);
    private final AtomicInteger pending = new AtomicInteger();
    private volatile int protocolMinor = 0;
    private volatile boolean stopped = false;

    private static final class Node {
        final long id;
        String path; // relative to the root, "" for the root; null once deleted
        long lookups;

        Node(long id, String path) {
            this.id = id;
            this.path = path;
        }
    }

    private static final class FileHandle {
        final FileChannel channel;
        final long nodeId;
        volatile boolean dirty;

        FileHandle(FileChannel channel, long nodeId) {
            this.channel = channel;
            this.nodeId = nodeId;
        }
    }

    private record DirHandle(List<String> names, List<Long> inodes) {
    }

    /** An error to reply with. */
    private static final class FuseError extends Exception {
        final int errno;

        FuseError(int errno) {
            super(null, null, false, false);
            this.errno = errno;
        }
    }

    public FuseSession(Path root, Path storage, Options options, InputStream fuseIn, OutputStream fuseOut) {
        this.root = root;
        this.storage = storage;
        this.options = options;
        this.in = fuseIn;
        this.out = fuseOut;
        this.workers = Executors.newFixedThreadPool(Math.max(1, options.threads()), r -> {
            var t = new Thread(r, "fuse-worker");
            t.setDaemon(true);
            return t;
        });
        var rootNode = new Node(ROOT_ID, "");
        rootNode.lookups = 1;
        nodes.put(ROOT_ID, rootNode);
        byPath.put("", rootNode);
    }

    /**
     * Reads and answers requests until the file system is unmounted.
     */
    public void run() throws IOException {
        byte[] buf = new byte[Fuse.READ_BUFFER_SIZE];
        try {
            while (!stopped) {
                int n;
                try {
                    n = in.read(buf);
                } catch (IOException e) {
                    String m = String.valueOf(e.getMessage());
                    if (m.contains("No such file or directory") || m.contains("Interrupted")) {
                        continue; // the request was interrupted before we read it
                    }
                    if (m.contains("No such device")) {
                        LOG.info("File system was unmounted.");
                        break;
                    }
                    throw e;
                }
                if (n < 0) {
                    LOG.info("FUSE device closed.");
                    break;
                }
                if (n < Fuse.IN_HEADER_SIZE) {
                    LOG.warn("Ignoring short FUSE request ({} bytes)", n);
                    continue;
                }
                var req = ByteBuffer.wrap(java.util.Arrays.copyOf(buf, n)).order(order);
                int opcode = req.getInt(4);
                switch (opcode) {
                    case Fuse.INIT, Fuse.FORGET, Fuse.BATCH_FORGET, Fuse.INTERRUPT, Fuse.DESTROY -> handle(req);
                    default -> {
                        pending.incrementAndGet();
                        workers.execute(() -> {
                            try {
                                handle(req);
                            } finally {
                                pending.decrementAndGet();
                            }
                        });
                    }
                }
            }
        } finally {
            shutdown();
        }
    }

    /** Waits for running requests and closes every open file. */
    public void shutdown() {
        stopped = true;
        workers.shutdown();
        try {
            if (!workers.awaitTermination(60, TimeUnit.SECONDS)) {
                LOG.warn("{} requests still running at shutdown", pending.get());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        for (var h : handles.values()) {
            if (h instanceof FileHandle fh) {
                try {
                    fh.channel.close();
                } catch (IOException e) {
                    LOG.warn("Closing an open file failed", e);
                }
            }
        }
        handles.clear();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // dispatching

    private void handle(ByteBuffer req) {
        int opcode = req.getInt(4);
        long unique = req.getLong(8);
        long nodeId = req.getLong(16);
        req.position(Fuse.IN_HEADER_SIZE);
        try {
            ByteBuffer reply = switch (opcode) {
                case Fuse.INIT -> init(req);
                case Fuse.FORGET -> {
                    forget(nodeId, req.getLong());
                    yield null;
                }
                case Fuse.BATCH_FORGET -> {
                    int count = req.getInt();
                    req.getInt();
                    for (int i = 0; i < count && req.remaining() >= 16; i++) {
                        forget(req.getLong(), req.getLong());
                    }
                    yield null;
                }
                case Fuse.INTERRUPT -> null; // requests are short; let them finish
                case Fuse.DESTROY -> {
                    stopped = true;
                    yield empty();
                }
                case Fuse.LOOKUP -> lookup(nodeId, cstring(req));
                case Fuse.GETATTR -> getattr(nodeId, req);
                case Fuse.SETATTR -> setattr(nodeId, req);
                case Fuse.READLINK -> readlink(nodeId);
                case Fuse.SYMLINK -> symlink(nodeId, cstring(req), cstring(req));
                case Fuse.MKNOD -> mknod(nodeId, req);
                case Fuse.MKDIR -> mkdir(nodeId, req);
                case Fuse.UNLINK -> remove(nodeId, cstring(req), false);
                case Fuse.RMDIR -> remove(nodeId, cstring(req), true);
                case Fuse.RENAME -> {
                    long newDir = req.getLong();
                    yield rename(nodeId, cstring(req), newDir, cstring(req), 0);
                }
                case Fuse.RENAME2 -> {
                    long newDir = req.getLong();
                    int flags = req.getInt();
                    req.getInt();
                    yield rename(nodeId, cstring(req), newDir, cstring(req), flags);
                }
                case Fuse.LINK -> throw new FuseError(Fuse.EPERM);
                case Fuse.OPEN -> open(nodeId, req.getInt());
                case Fuse.CREATE -> create(nodeId, req);
                case Fuse.READ -> read(req);
                case Fuse.WRITE -> write(req);
                case Fuse.STATFS -> statfs();
                case Fuse.FLUSH -> flush(req.getLong());
                case Fuse.FSYNC -> fsync(req.getLong());
                case Fuse.RELEASE -> release(req.getLong());
                case Fuse.OPENDIR -> opendir(nodeId);
                case Fuse.READDIR -> readdir(req);
                case Fuse.RELEASEDIR -> {
                    handles.remove(req.getLong());
                    yield empty();
                }
                case Fuse.FSYNCDIR -> empty();
                case Fuse.ACCESS -> access(nodeId, req.getInt());
                case Fuse.GETXATTR, Fuse.LISTXATTR, Fuse.SETXATTR, Fuse.REMOVEXATTR -> throw new FuseError(Fuse.ENOSYS);
                default -> throw new FuseError(Fuse.ENOSYS);
            };
            if (reply != null) {
                send(unique, 0, reply);
            }
        } catch (FuseError e) {
            send(unique, e.errno, null);
        } catch (Exception e) {
            int errno = errno(e);
            if (errno == Fuse.EIO) {
                LOG.warn("FUSE request {} failed", opcode, e);
            } else {
                LOG.debug("FUSE request {} failed: {}", opcode, e.toString());
            }
            send(unique, errno, null);
        }
    }

    private void send(long unique, int errno, ByteBuffer payload) {
        int len = Fuse.OUT_HEADER_SIZE + (payload == null ? 0 : payload.limit());
        var b = ByteBuffer.allocate(len).order(order);
        b.putInt(len).putInt(-errno).putLong(unique);
        if (payload != null) {
            payload.rewind();
            b.put(payload);
        }
        try {
            synchronized (out) {
                out.write(b.array(), 0, len);
            }
        } catch (IOException e) {
            // ENOENT: the request was interrupted in the meantime; ENODEV: unmounted
            LOG.debug("Reply to request {} not delivered: {}", unique, e.getMessage());
        }
    }

    private ByteBuffer empty() {
        return ByteBuffer.allocate(0);
    }

    private ByteBuffer alloc(int size) {
        return ByteBuffer.allocate(size).order(order);
    }

    private static String cstring(ByteBuffer b) {
        int start = b.position();
        int end = start;
        while (end < b.limit() && b.get(end) != 0) {
            end++;
        }
        String s = new String(b.array(), start, end - start, StandardCharsets.UTF_8);
        b.position(Math.min(end + 1, b.limit()));
        return s;
    }

    static int errno(Throwable e) {
        if (e instanceof NoSuchFileException) return Fuse.ENOENT;
        if (e instanceof FileAlreadyExistsException) return Fuse.EEXIST;
        if (e instanceof DirectoryNotEmptyException) return Fuse.ENOTEMPTY;
        if (e instanceof NotDirectoryException) return Fuse.ENOTDIR;
        if (e instanceof AccessDeniedException) return Fuse.EACCES;
        if (e instanceof NotLinkException) return Fuse.EINVAL;
        if (e instanceof ReadOnlyFileSystemException) return Fuse.EROFS;
        if (e instanceof UnsupportedOperationException) return Fuse.EOPNOTSUPP;
        if (e instanceof IllegalArgumentException) return Fuse.EINVAL;
        if (e instanceof FileSystemException fse) {
            String r = String.valueOf(fse.getReason()) + " " + e.getClass().getSimpleName();
            if (r.contains("Is a directory")) return Fuse.EISDIR;
            if (r.contains("Not a directory")) return Fuse.ENOTDIR;
            if (r.contains("NameTooLong") || r.contains("too long")) return Fuse.ENAMETOOLONG;
            if (r.contains("Read-only")) return Fuse.EROFS;
        }
        return Fuse.EIO;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // nodes

    private Path path(String rel) {
        return rel.isEmpty() ? root : root.resolve(rel);
    }

    private static String child(String parent, String name) throws FuseError {
        if (name.isEmpty() || name.equals(".") || name.equals("..") || name.indexOf('/') >= 0) {
            throw new FuseError(Fuse.EINVAL);
        }
        return parent.isEmpty() ? name : parent + "/" + name;
    }

    /** The current path of a node; ENOENT when the node is unknown or was deleted. */
    private String pathOf(long nodeId) throws FuseError {
        synchronized (lock) {
            var n = nodes.get(nodeId);
            if (n == null || n.path == null) {
                throw new FuseError(Fuse.ENOENT);
            }
            return n.path;
        }
    }

    /** Stable inode number for a path while nobody holds a node for it (used for directory listings). */
    private static long hashIno(String rel) {
        return (rel.hashCode() & 0x3FFFFFFFL) | 0x40000000L;
    }

    /** Returns the node for a path, counting one more kernel reference. */
    private Node ref(String rel) {
        synchronized (lock) {
            var n = byPath.get(rel);
            if (n == null) {
                long id = hashIno(rel);
                if (nodes.containsKey(id)) {
                    id = nextNodeId.getAndIncrement();
                }
                n = new Node(id, rel);
                nodes.put(id, n);
                byPath.put(rel, n);
            }
            n.lookups++;
            return n;
        }
    }

    private void forget(long nodeId, long count) {
        if (nodeId == ROOT_ID) {
            return;
        }
        synchronized (lock) {
            var n = nodes.get(nodeId);
            if (n == null) {
                return;
            }
            n.lookups -= count;
            if (n.lookups <= 0) {
                nodes.remove(nodeId);
                if (n.path != null && byPath.get(n.path) == n) {
                    byPath.remove(n.path);
                }
            }
        }
    }

    private long inoFor(String rel) {
        synchronized (lock) {
            var n = byPath.get(rel);
            return n != null ? n.id : hashIno(rel);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // attributes

    private BasicFileAttributes attrs(String rel) throws IOException {
        return Files.readAttributes(path(rel), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private void putAttr(ByteBuffer b, long ino, BasicFileAttributes a) {
        int type = a.isDirectory() ? Fuse.S_IFDIR : a.isSymbolicLink() ? Fuse.S_IFLNK : Fuse.S_IFREG;
        long size = a.isDirectory() ? BLOCK_SIZE : a.size();
        putAttr(b, ino, type, size, a.lastAccessTime(), a.lastModifiedTime());
    }

    private void putAttr(ByteBuffer b, long ino, int type, long size, FileTime atime, FileTime mtime) {
        int perm;
        if (type == Fuse.S_IFLNK) {
            perm = 0777;
        } else if (type == Fuse.S_IFDIR) {
            perm = options.readOnly() ? 0555 : 0777;
        } else {
            perm = options.readOnly() ? 0444 : 0666;
        }
        Instant at = (atime != null ? atime : mtime).toInstant();
        Instant mt = mtime.toInstant();
        b.putLong(ino);
        b.putLong(size);
        b.putLong((size + 511) / 512);
        b.putLong(at.getEpochSecond());
        b.putLong(mt.getEpochSecond());
        b.putLong(mt.getEpochSecond()); // ctime
        b.putInt(at.getNano());
        b.putInt(mt.getNano());
        b.putInt(mt.getNano());
        b.putInt(type | perm);
        b.putInt(type == Fuse.S_IFDIR ? 2 : 1); // nlink
        b.putInt(options.uid());
        b.putInt(options.gid());
        b.putInt(0); // rdev
        b.putInt(BLOCK_SIZE);
        b.putInt(0); // padding
    }

    private ByteBuffer entry(Node n, BasicFileAttributes a) {
        var b = alloc(Fuse.ENTRY_OUT_SIZE);
        b.putLong(n.id);
        b.putLong(0); // generation
        b.putLong(TIMEOUT_SEC);
        b.putLong(TIMEOUT_SEC);
        b.putInt(0);
        b.putInt(0);
        putAttr(b, n.id, a);
        return b;
    }

    private ByteBuffer attrOut(long ino, BasicFileAttributes a) {
        var b = alloc(Fuse.ATTR_OUT_SIZE);
        b.putLong(TIMEOUT_SEC);
        b.putInt(0);
        b.putInt(0);
        putAttr(b, ino, a);
        return b;
    }

    private void checkWritable() throws FuseError {
        if (options.readOnly()) {
            throw new FuseError(Fuse.EROFS);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // operations

    private ByteBuffer init(ByteBuffer req) {
        int major = req.getInt();
        int minor = req.getInt();
        int maxReadahead = req.getInt();
        int flags = req.getInt();
        var b = alloc(Fuse.INIT_OUT_SIZE);
        if (major > Fuse.KERNEL_VERSION) {
            // the kernel will ask again with our major version
            b.putInt(Fuse.KERNEL_VERSION).putInt(Fuse.KERNEL_MINOR_VERSION);
            b.limit(8);
            return b;
        }
        protocolMinor = Math.min(minor, Fuse.KERNEL_MINOR_VERSION);
        int wanted = Fuse.FUSE_ASYNC_READ | Fuse.FUSE_BIG_WRITES | Fuse.FUSE_AUTO_INVAL_DATA | Fuse.FUSE_PARALLEL_DIROPS;
        b.putInt(Fuse.KERNEL_VERSION);
        b.putInt(protocolMinor);
        b.putInt(maxReadahead);
        b.putInt(flags & wanted);
        b.putShort((short) 12); // max_background
        b.putShort((short) 9); // congestion_threshold
        b.putInt(Fuse.MAX_WRITE);
        b.putInt(1); // time_gran (ns)
        b.limit(protocolMinor >= 23 ? Fuse.INIT_OUT_SIZE : Fuse.INIT_OUT_SIZE_COMPAT);
        LOG.info("FUSE connection ready (kernel protocol {}.{}, using {}.{}).", major, minor, Fuse.KERNEL_VERSION, protocolMinor);
        return b;
    }

    private ByteBuffer lookup(long parent, String name) throws Exception {
        String rel = child(pathOf(parent), name);
        BasicFileAttributes a;
        try {
            a = attrs(rel);
        } catch (NoSuchFileException e) {
            // negative entry: lets the kernel remember for a moment that the name does not exist
            var b = alloc(Fuse.ENTRY_OUT_SIZE);
            b.putLong(0).putLong(0).putLong(TIMEOUT_SEC).putLong(TIMEOUT_SEC).putInt(0).putInt(0);
            return b;
        }
        return entry(ref(rel), a);
    }

    private ByteBuffer getattr(long nodeId, ByteBuffer req) throws Exception {
        int flags = req.getInt();
        req.getInt();
        long fh = req.getLong();
        String rel;
        synchronized (lock) {
            var n = nodes.get(nodeId);
            if (n == null) {
                throw new FuseError(Fuse.ENOENT);
            }
            rel = n.path;
        }
        if (rel == null) {
            // deleted, but still open
            if ((flags & 1) != 0 && handles.get(fh) instanceof FileHandle h) {
                var now = FileTime.from(Instant.now());
                var b = alloc(Fuse.ATTR_OUT_SIZE);
                b.putLong(TIMEOUT_SEC).putInt(0).putInt(0);
                putAttr(b, nodeId, Fuse.S_IFREG, h.channel.size(), now, now);
                return b;
            }
            throw new FuseError(Fuse.ENOENT);
        }
        return attrOut(nodeId, attrs(rel));
    }

    private ByteBuffer setattr(long nodeId, ByteBuffer req) throws Exception {
        int valid = req.getInt();
        req.getInt();
        long fh = req.getLong();
        long size = req.getLong();
        req.getLong(); // lock_owner
        long atime = req.getLong();
        long mtime = req.getLong();
        req.getLong(); // ctime
        int atimensec = req.getInt();
        int mtimensec = req.getInt();
        String rel = pathOf(nodeId);
        int changes = Fuse.FATTR_SIZE | Fuse.FATTR_ATIME | Fuse.FATTR_MTIME | Fuse.FATTR_ATIME_NOW | Fuse.FATTR_MTIME_NOW
                | Fuse.FATTR_MODE | Fuse.FATTR_UID | Fuse.FATTR_GID;
        if ((valid & changes) != 0) {
            checkWritable();
        }
        if ((valid & Fuse.FATTR_SIZE) != 0) {
            if ((valid & Fuse.FATTR_FH) != 0 && handles.get(fh) instanceof FileHandle h) {
                setSize(h.channel, size);
                h.dirty = true;
            } else {
                try (var ch = FileChannel.open(path(rel), StandardOpenOption.WRITE)) {
                    setSize(ch, size);
                }
            }
        }
        if ((valid & (Fuse.FATTR_ATIME | Fuse.FATTR_MTIME | Fuse.FATTR_ATIME_NOW | Fuse.FATTR_MTIME_NOW)) != 0) {
            var now = FileTime.from(Instant.now());
            FileTime a = (valid & Fuse.FATTR_ATIME_NOW) != 0 ? now
                    : (valid & Fuse.FATTR_ATIME) != 0 ? FileTime.from(Instant.ofEpochSecond(atime, atimensec)) : null;
            FileTime m = (valid & Fuse.FATTR_MTIME_NOW) != 0 ? now
                    : (valid & Fuse.FATTR_MTIME) != 0 ? FileTime.from(Instant.ofEpochSecond(mtime, mtimensec)) : null;
            Files.getFileAttributeView(path(rel), BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS).setTimes(m, a, null);
        }
        // mode, owner and group are fixed for the whole mount: accepted, but nothing changes
        return attrOut(nodeId, attrs(rel));
    }

    private static void setSize(FileChannel ch, long size) throws IOException {
        long current = ch.size();
        if (size < current) {
            ch.truncate(size);
        } else if (size > current) {
            ch.write(ByteBuffer.wrap(new byte[1]), size - 1);
        }
    }

    private ByteBuffer readlink(long nodeId) throws Exception {
        var target = Files.readSymbolicLink(path(pathOf(nodeId))).toString().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.wrap(target);
    }

    private ByteBuffer symlink(long parent, String name, String target) throws Exception {
        checkWritable();
        String rel = child(pathOf(parent), name);
        Files.createSymbolicLink(path(rel), root.getFileSystem().getPath(target));
        return entry(ref(rel), attrs(rel));
    }

    private ByteBuffer mknod(long parent, ByteBuffer req) throws Exception {
        int mode = req.getInt();
        req.getInt(); // rdev
        if (protocolMinor >= 12) {
            req.getInt(); // umask
            req.getInt();
        }
        String name = cstring(req);
        checkWritable();
        if ((mode & Fuse.S_IFMT) != Fuse.S_IFREG) {
            throw new FuseError(Fuse.EPERM);
        }
        String rel = child(pathOf(parent), name);
        Files.createFile(path(rel));
        return entry(ref(rel), attrs(rel));
    }

    private ByteBuffer mkdir(long parent, ByteBuffer req) throws Exception {
        req.getInt(); // mode
        req.getInt(); // umask
        String name = cstring(req);
        checkWritable();
        String rel = child(pathOf(parent), name);
        Files.createDirectory(path(rel));
        return entry(ref(rel), attrs(rel));
    }

    private ByteBuffer remove(long parent, String name, boolean dir) throws Exception {
        checkWritable();
        String rel = child(pathOf(parent), name);
        var a = attrs(rel);
        if (dir && !a.isDirectory()) {
            throw new FuseError(Fuse.ENOTDIR);
        }
        if (!dir && a.isDirectory()) {
            throw new FuseError(Fuse.EISDIR);
        }
        Files.delete(path(rel));
        synchronized (lock) {
            var n = byPath.remove(rel);
            if (n != null) {
                n.path = null;
            }
        }
        return empty();
    }

    private ByteBuffer rename(long oldParent, String oldName, long newParent, String newName, int flags) throws Exception {
        checkWritable();
        if ((flags & ~Fuse.RENAME_NOREPLACE) != 0) {
            throw new FuseError(Fuse.EINVAL); // RENAME_EXCHANGE, RENAME_WHITEOUT
        }
        String from = child(pathOf(oldParent), oldName);
        String to = child(pathOf(newParent), newName);
        if (from.equals(to)) {
            return empty();
        }
        if (to.startsWith(from + "/")) {
            throw new FuseError(Fuse.EINVAL); // into itself
        }
        var src = attrs(from);
        BasicFileAttributes dst = null;
        try {
            dst = attrs(to);
        } catch (NoSuchFileException e) {
            // fine
        }
        if (dst != null) {
            if ((flags & Fuse.RENAME_NOREPLACE) != 0) {
                throw new FuseError(Fuse.EEXIST);
            }
            if (src.isDirectory() && !dst.isDirectory()) {
                throw new FuseError(Fuse.ENOTDIR);
            }
            if (!src.isDirectory() && dst.isDirectory()) {
                throw new FuseError(Fuse.EISDIR);
            }
            if (dst.isDirectory()) {
                try (var s = Files.newDirectoryStream(path(to))) {
                    if (s.iterator().hasNext()) {
                        throw new FuseError(Fuse.ENOTEMPTY);
                    }
                }
            }
            Files.delete(path(to));
        }
        try {
            Files.move(path(from), path(to), StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(path(from), path(to));
        }
        synchronized (lock) {
            var replaced = byPath.remove(to);
            if (replaced != null) {
                replaced.path = null;
            }
            var moved = new ArrayList<Node>();
            for (var e : byPath.entrySet()) {
                if (e.getKey().equals(from) || e.getKey().startsWith(from + "/")) {
                    moved.add(e.getValue());
                }
            }
            for (var n : moved) {
                byPath.remove(n.path);
            }
            for (var n : moved) {
                n.path = to + n.path.substring(from.length());
                byPath.put(n.path, n);
            }
        }
        return empty();
    }

    private Set<OpenOption> openOptions(int flags) throws FuseError {
        var opts = new HashSet<OpenOption>();
        switch (flags & Fuse.O_ACCMODE) {
            case Fuse.O_WRONLY -> opts.add(StandardOpenOption.WRITE);
            case Fuse.O_RDWR -> {
                opts.add(StandardOpenOption.READ);
                opts.add(StandardOpenOption.WRITE);
            }
            default -> opts.add(StandardOpenOption.READ);
        }
        if (opts.contains(StandardOpenOption.WRITE)) {
            checkWritable();
            if ((flags & Fuse.O_TRUNC) != 0) {
                opts.add(StandardOpenOption.TRUNCATE_EXISTING);
            }
        }
        return opts;
    }

    private ByteBuffer openOut(long fh) {
        var b = alloc(Fuse.OPEN_OUT_SIZE);
        b.putLong(fh).putInt(0).putInt(0);
        return b;
    }

    private ByteBuffer open(long nodeId, int flags) throws Exception {
        var opts = openOptions(flags);
        String rel = pathOf(nodeId);
        if (attrs(rel).isDirectory()) {
            throw new FuseError(Fuse.EISDIR);
        }
        var ch = FileChannel.open(path(rel), opts);
        long fh = nextHandle.getAndIncrement();
        handles.put(fh, new FileHandle(ch, nodeId));
        return openOut(fh);
    }

    private ByteBuffer create(long parent, ByteBuffer req) throws Exception {
        int flags = req.getInt();
        req.getInt(); // mode
        if (protocolMinor >= 12) {
            req.getInt(); // umask
            req.getInt();
        }
        String name = cstring(req);
        checkWritable();
        String rel = child(pathOf(parent), name);
        var opts = openOptions((flags & ~Fuse.O_ACCMODE) | Fuse.O_RDWR); // a new file is always opened for reading and writing
        opts.add((flags & Fuse.O_EXCL) != 0 ? StandardOpenOption.CREATE_NEW : StandardOpenOption.CREATE);
        var ch = FileChannel.open(path(rel), opts);
        Node n;
        BasicFileAttributes a;
        try {
            a = attrs(rel);
            n = ref(rel);
        } catch (IOException e) {
            ch.close();
            throw e;
        }
        long fh = nextHandle.getAndIncrement();
        var h = new FileHandle(ch, n.id);
        h.dirty = true;
        handles.put(fh, h);
        var e = entry(n, a);
        var o = openOut(fh);
        var b = alloc(Fuse.ENTRY_OUT_SIZE + Fuse.OPEN_OUT_SIZE);
        b.put(e.rewind()).put(o.rewind());
        return b;
    }

    private FileHandle fileHandle(long fh) throws FuseError {
        if (handles.get(fh) instanceof FileHandle h) {
            return h;
        }
        throw new FuseError(Fuse.EBADF);
    }

    private ByteBuffer read(ByteBuffer req) throws Exception {
        long fh = req.getLong();
        long offset = req.getLong();
        int size = req.getInt();
        var h = fileHandle(fh);
        var b = ByteBuffer.allocate(Math.max(0, size));
        while (b.hasRemaining()) {
            int r = h.channel.read(b, offset + b.position());
            if (r < 0) {
                break;
            }
        }
        b.flip();
        return b;
    }

    private ByteBuffer write(ByteBuffer req) throws Exception {
        long fh = req.getLong();
        long offset = req.getLong();
        int size = req.getInt();
        checkWritable();
        var h = fileHandle(fh);
        int dataStart = req.limit() - size;
        if (size < 0 || dataStart < Fuse.IN_HEADER_SIZE) {
            throw new FuseError(Fuse.EINVAL);
        }
        var data = ByteBuffer.wrap(req.array(), dataStart, size);
        long pos = offset;
        while (data.hasRemaining()) {
            pos += h.channel.write(data, pos);
        }
        h.dirty = true;
        var b = alloc(Fuse.WRITE_OUT_SIZE);
        b.putInt(size).putInt(0);
        return b;
    }

    private ByteBuffer flush(long fh) throws Exception {
        if (handles.get(fh) instanceof FileHandle h && h.dirty) {
            h.dirty = false;
            h.channel.force(false);
        }
        return empty();
    }

    private ByteBuffer fsync(long fh) throws Exception {
        if (handles.get(fh) instanceof FileHandle h) {
            h.channel.force(true);
        }
        return empty();
    }

    private ByteBuffer release(long fh) throws Exception {
        var h = handles.remove(fh);
        if (h instanceof FileHandle f) {
            f.channel.close();
        }
        return empty();
    }

    private ByteBuffer opendir(long nodeId) throws Exception {
        String rel = pathOf(nodeId);
        var names = new ArrayList<String>();
        var inodes = new ArrayList<Long>();
        names.add(".");
        inodes.add(nodeId);
        names.add("..");
        inodes.add(rel.isEmpty() ? ROOT_ID : inoFor(rel.contains("/") ? rel.substring(0, rel.lastIndexOf('/')) : ""));
        try (var s = Files.newDirectoryStream(path(rel))) {
            for (var p : s) {
                String name = p.getFileName().toString();
                names.add(name);
                inodes.add(inoFor(rel.isEmpty() ? name : rel + "/" + name));
            }
        }
        long fh = nextHandle.getAndIncrement();
        handles.put(fh, new DirHandle(names, inodes));
        return openOut(fh);
    }

    private ByteBuffer readdir(ByteBuffer req) throws Exception {
        long fh = req.getLong();
        long offset = req.getLong();
        int size = req.getInt();
        if (!(handles.get(fh) instanceof DirHandle d)) {
            throw new FuseError(Fuse.EBADF);
        }
        var b = alloc(Math.max(0, size));
        for (int i = (int) Math.max(0, offset); i < d.names().size(); i++) {
            byte[] name = d.names().get(i).getBytes(StandardCharsets.UTF_8);
            int recLen = (Fuse.DIRENT_HEADER_SIZE + name.length + 7) & ~7;
            if (b.remaining() < recLen) {
                break;
            }
            int start = b.position();
            b.putLong(d.inodes().get(i));
            b.putLong(i + 1); // offset of the next entry
            b.putInt(name.length);
            b.putInt(Fuse.DT_UNKNOWN);
            b.put(name);
            while (b.position() < start + recLen) {
                b.put((byte) 0);
            }
        }
        b.flip();
        return b;
    }

    private ByteBuffer statfs() throws IOException {
        FileStore store = Files.getFileStore(storage);
        long total = store.getTotalSpace() / BLOCK_SIZE;
        long free = store.getUnallocatedSpace() / BLOCK_SIZE;
        long avail = store.getUsableSpace() / BLOCK_SIZE;
        var b = alloc(Fuse.STATFS_OUT_SIZE);
        b.putLong(total).putLong(free).putLong(avail);
        b.putLong(0).putLong(0); // files, ffree: unknown
        b.putInt(BLOCK_SIZE); // bsize
        b.putInt(255); // namelen
        b.putInt(BLOCK_SIZE); // frsize
        return b.position(Fuse.STATFS_OUT_SIZE);
    }

    private ByteBuffer access(long nodeId, int mask) throws Exception {
        String rel = pathOf(nodeId);
        attrs(rel); // must exist
        if (options.readOnly() && (mask & Fuse.W_OK) != 0) {
            throw new FuseError(Fuse.EROFS);
        }
        return empty();
    }
}
