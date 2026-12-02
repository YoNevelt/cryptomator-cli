package org.cryptomator.cli;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Wraps STDIN so that readers created on top of it never consume more than the current line.
 * <p>
 * picocli reads each interactive option with a <em>new</em> {@code BufferedReader} on {@code System.in} when there is no terminal (i.e. input is piped).
 * A normal buffered reader reads ahead and swallows the following lines, so a second interactive option (e.g. old and new passphrase) would read nothing.
 * This stream hands out one byte per read call and reports nothing as available, so the decoder and reader stop right after the line terminator.
 * The LF of a CRLF pair is dropped, because a reader stops at the CR and the next reader would otherwise see an empty line.
 */
final class LineByLineInputStream extends FilterInputStream {

    private boolean lastWasCarriageReturn = false;

    LineByLineInputStream(InputStream in) {
        super(in);
    }

    @Override
    public synchronized int read() throws IOException {
        int b = in.read();
        if (lastWasCarriageReturn && b == '\n') {
            b = in.read();
        }
        lastWasCarriageReturn = b == '\r';
        return b;
    }

    @Override
    public synchronized int read(byte[] buf, int off, int len) throws IOException {
        if (len == 0) {
            return 0;
        }
        int b = read();
        if (b == -1) {
            return -1;
        }
        buf[off] = (byte) b;
        return 1;
    }

    @Override
    public int available() {
        return 0;
    }

    @Override
    public long skip(long n) throws IOException {
        long skipped = 0;
        while (skipped < n && read() != -1) {
            skipped++;
        }
        return skipped;
    }

    @Override
    public boolean markSupported() {
        return false;
    }
}
