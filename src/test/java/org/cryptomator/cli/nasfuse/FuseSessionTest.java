package org.cryptomator.cli.nasfuse;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Talks to {@link FuseSession} like the kernel does: one request per read, one reply per write.
 * The served tree is a plain temporary folder here; on the NAS it is the root of an unlocked vault.
 */
class FuseSessionTest {

    private static final ByteOrder ORDER = ByteOrder.nativeOrder();
    private static final long ROOT = 1;

    @TempDir
    Path dir;

    private final BlockingQueue<byte[]> requests = new LinkedBlockingQueue<>();
    private final BlockingQueue<byte[]> replies = new LinkedBlockingQueue<>();
    private final AtomicLong unique = new AtomicLong(1);
    private Thread thread;

    private static final byte[] END = new byte[0];

    @BeforeEach
    void start() throws Exception {
        InputStream in = new InputStream() {
            @Override
            public int read() {
                throw new UnsupportedOperationException();
            }

            @Override
            public int read(byte[] b) throws java.io.IOException {
                try {
                    byte[] r = requests.take();
                    if (r == END) {
                        throw new java.io.IOException("No such device"); // = unmounted
                    }
                    System.arraycopy(r, 0, b, 0, r.length);
                    return r.length;
                } catch (InterruptedException e) {
                    throw new java.io.IOException(e);
                }
            }
        };
        OutputStream out = new OutputStream() {
            @Override
            public void write(int b) {
                throw new UnsupportedOperationException();
            }

            @Override
            public void write(byte[] b, int off, int len) {
                replies.add(java.util.Arrays.copyOfRange(b, off, off + len));
            }
        };
        var session = new FuseSession(dir, dir, new FuseSession.Options(1234, 5678, false, 2), in, out);
        thread = new Thread(() -> {
            try {
                session.run();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        thread.start();
        var init = call(Fuse.INIT, 0, b -> b.putInt(7).putInt(31).putInt(131072).putInt(0xFFFFFFFF), 16);
        Assertions.assertEquals(0, init.error);
        Assertions.assertEquals(7, init.body.getInt());
        Assertions.assertEquals(26, init.body.getInt());
        Assertions.assertEquals(64, init.body.limit());
    }

    @AfterEach
    void stop() throws Exception {
        requests.add(END);
        thread.join(10_000);
    }

    private record Reply(int error, ByteBuffer body) {
    }

    private interface Body {
        void put(ByteBuffer b);
    }

    private Reply call(int opcode, long node, Body body, int bodySize, String... names) throws Exception {
        int namesLen = 0;
        for (var n : names) {
            namesLen += n.getBytes(StandardCharsets.UTF_8).length + 1;
        }
        var b = ByteBuffer.allocate(40 + bodySize + namesLen).order(ORDER);
        long u = unique.getAndIncrement();
        b.putInt(b.capacity()).putInt(opcode).putLong(u).putLong(node).putInt(0).putInt(0).putInt(0).putInt(0);
        if (body != null) {
            body.put(b);
        }
        for (var n : names) {
            b.put(n.getBytes(StandardCharsets.UTF_8)).put((byte) 0);
        }
        requests.add(b.array());
        byte[] r = replies.poll(10, TimeUnit.SECONDS);
        Assertions.assertNotNull(r, "no reply to opcode " + opcode);
        var rb = ByteBuffer.wrap(r).order(ORDER);
        Assertions.assertEquals(r.length, rb.getInt());
        int error = -rb.getInt();
        Assertions.assertEquals(u, rb.getLong());
        return new Reply(error, rb.slice().order(ORDER));
    }

    private Reply call(int opcode, long node, String... names) throws Exception {
        return call(opcode, node, null, 0, names);
    }

    // entry_out: nodeid, generation, entry_valid, attr_valid, 2 x nsec, then attr (ino, size, ...)
    private static long nodeOf(Reply r) {
        return r.body.getLong(0);
    }

    private static long sizeOf(Reply r, int attrOffset) {
        return r.body.getLong(attrOffset + 8);
    }

    private static int modeOf(Reply r, int attrOffset) {
        return r.body.getInt(attrOffset + 60);
    }

    private static int uidOf(Reply r, int attrOffset) {
        return r.body.getInt(attrOffset + 68);
    }

    private long open(long node, int flags) throws Exception {
        var r = call(Fuse.OPEN, node, b -> b.putInt(flags).putInt(0), 8);
        Assertions.assertEquals(0, r.error);
        return r.body.getLong(0);
    }

    private List<String> list(long node) throws Exception {
        var o = call(Fuse.OPENDIR, node, b -> b.putInt(0).putInt(0), 8);
        Assertions.assertEquals(0, o.error);
        long fh = o.body.getLong(0);
        var names = new ArrayList<String>();
        long offset = 0;
        while (true) {
            long off = offset;
            var r = call(Fuse.READDIR, node, b -> b.putLong(fh).putLong(off).putInt(200).putInt(0).putLong(0).putInt(0).putInt(0), 40);
            Assertions.assertEquals(0, r.error);
            if (r.body.limit() == 0) {
                break;
            }
            while (r.body.remaining() >= 24) {
                int start = r.body.position();
                r.body.getLong();
                offset = r.body.getLong();
                int len = r.body.getInt();
                r.body.getInt();
                byte[] n = new byte[len];
                r.body.get(n);
                names.add(new String(n, StandardCharsets.UTF_8));
                r.body.position(start + ((24 + len + 7) & ~7));
            }
        }
        call(Fuse.RELEASEDIR, node, b -> b.putLong(fh).putInt(0).putInt(0).putLong(0), 24);
        return names;
    }

    @Test
    void createWriteReadRenameDelete() throws Exception {
        // create + write
        var c = call(Fuse.CREATE, ROOT, b -> b.putInt(Fuse.O_WRONLY | 0100 | Fuse.O_TRUNC).putInt(0644).putInt(022).putInt(0), 16, "a.txt");
        Assertions.assertEquals(0, c.error);
        long node = nodeOf(c);
        Assertions.assertEquals(1234, uidOf(c, 40));
        long fh = c.body.getLong(128);
        byte[] data = "hello, vault".getBytes(StandardCharsets.UTF_8);
        var w = call(Fuse.WRITE, node, b -> b.putLong(fh).putLong(0).putInt(data.length).putInt(0).putLong(0).putInt(0).putInt(0).put(data), 40 + data.length);
        Assertions.assertEquals(0, w.error);
        Assertions.assertEquals(data.length, w.body.getInt(0));
        Assertions.assertEquals(0, call(Fuse.FLUSH, node, b -> b.putLong(fh).putInt(0).putInt(0).putLong(0), 24).error);
        Assertions.assertEquals(0, call(Fuse.RELEASE, node, b -> b.putLong(fh).putInt(0).putInt(0).putLong(0), 24).error);
        Assertions.assertEquals("hello, vault", Files.readString(dir.resolve("a.txt")));

        // lookup + getattr
        var l = call(Fuse.LOOKUP, ROOT, "a.txt");
        Assertions.assertEquals(node, nodeOf(l));
        Assertions.assertEquals(data.length, sizeOf(l, 40));
        Assertions.assertEquals(Fuse.S_IFREG | 0666, modeOf(l, 40));

        // read back
        long rfh = open(node, 0);
        var r = call(Fuse.READ, node, b -> b.putLong(rfh).putLong(7).putInt(100).putInt(0).putLong(0).putInt(0).putInt(0), 40);
        Assertions.assertEquals("vault", StandardCharsets.UTF_8.decode(r.body).toString());
        call(Fuse.RELEASE, node, b -> b.putLong(rfh).putInt(0).putInt(0).putLong(0), 24);

        // truncate via setattr (grow, then shrink)
        var s = call(Fuse.SETATTR, node, b -> b.putInt(Fuse.FATTR_SIZE).putInt(0).putLong(0).putLong(20).putLong(0).putLong(0).putLong(0).putLong(0)
                .putInt(0).putInt(0).putInt(0).putInt(0).putInt(0).putInt(0).putInt(0).putInt(0), 88);
        Assertions.assertEquals(0, s.error);
        Assertions.assertEquals(20, Files.size(dir.resolve("a.txt")));

        // directory listing
        Assertions.assertTrue(list(ROOT).containsAll(List.of(".", "..", "a.txt")));

        // rename, then the old name is gone (negative entry) and the node follows the file
        Assertions.assertEquals(0, call(Fuse.MKDIR, ROOT, b -> b.putInt(0755).putInt(022), 8, "sub").error);
        long sub = nodeOf(call(Fuse.LOOKUP, ROOT, "sub"));
        Assertions.assertEquals(0, call(Fuse.RENAME, ROOT, b -> b.putLong(sub), 8, "a.txt", "b.txt").error);
        Assertions.assertTrue(Files.exists(dir.resolve("sub/b.txt")));
        Assertions.assertEquals(0L, nodeOf(call(Fuse.LOOKUP, ROOT, "a.txt")));
        Assertions.assertEquals(0, call(Fuse.GETATTR, node, b -> b.putInt(0).putInt(0).putLong(0), 16).error);
        Assertions.assertEquals(List.of(".", "..", "b.txt"), list(sub));

        // rmdir of a non-empty folder fails, unlink + rmdir work
        Assertions.assertEquals(Fuse.ENOTEMPTY, call(Fuse.RMDIR, ROOT, "sub").error);
        Assertions.assertEquals(0, call(Fuse.UNLINK, sub, "b.txt").error);
        Assertions.assertEquals(0, call(Fuse.RMDIR, ROOT, "sub").error);
        Assertions.assertFalse(Files.exists(dir.resolve("sub")));
    }

    @Test
    void errors() throws Exception {
        Assertions.assertEquals(Fuse.ENOENT, call(Fuse.GETATTR, 999, b -> b.putInt(0).putInt(0).putLong(0), 16).error);
        Assertions.assertEquals(Fuse.ENOSYS, call(Fuse.GETXATTR, ROOT, b -> b.putInt(100).putInt(0), 8, "user.x").error);
        Assertions.assertEquals(Fuse.EPERM, call(Fuse.LINK, ROOT).error);
        Assertions.assertEquals(Fuse.EINVAL, call(Fuse.MKDIR, ROOT, b -> b.putInt(0755).putInt(0), 8, "..").error);
        Assertions.assertEquals(Fuse.ENOSYS, call(99, ROOT).error);
        Files.createDirectory(dir.resolve("d"));
        long d = nodeOf(call(Fuse.LOOKUP, ROOT, "d"));
        Assertions.assertEquals(Fuse.EISDIR, call(Fuse.OPEN, d, b -> b.putInt(0).putInt(0), 8).error);
        Assertions.assertEquals(Fuse.EEXIST,
                call(Fuse.CREATE, ROOT, b -> b.putInt(Fuse.O_WRONLY | 0100 | Fuse.O_EXCL).putInt(0644).putInt(0).putInt(0), 16, "d").error);
    }
}
