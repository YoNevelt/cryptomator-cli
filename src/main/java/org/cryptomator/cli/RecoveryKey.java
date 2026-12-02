package org.cryptomator.cli;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * Recovery keys in the format of the Cryptomator desktop app (RecoveryKeyFactory / WordEncoder): the 64 byte raw
 * masterkey plus the two low-order bytes of its CRC32 (in Guava's little-endian order), encoded as 44 words of the
 * 4096-word English list, two words per three bytes. A key made here can be used in the desktop app and vice versa.
 */
final class RecoveryKey {

    private static final String WORD_FILE = "4096words_en.txt";
    private static final int WORD_COUNT = 4096;
    private static final int KEY_LENGTH = 64;
    private static final List<String> WORDS;
    private static final Map<String, Integer> INDICES = new HashMap<>();

    static {
        try (var in = RecoveryKey.class.getResourceAsStream(WORD_FILE)) {
            if (in == null) {
                throw new IllegalStateException("Word list missing: " + WORD_FILE);
            }
            var reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.US_ASCII));
            WORDS = reader.lines().limit(WORD_COUNT).toList();
        } catch (IOException e) {
            throw new IllegalStateException("Word list unreadable", e);
        }
        if (WORDS.size() != WORD_COUNT) {
            throw new IllegalStateException("Word list incomplete");
        }
        for (int i = 0; i < WORD_COUNT; i++) {
            INDICES.put(WORDS.get(i), i);
        }
    }

    private RecoveryKey() {
    }

    /** Invalid recovery key (unknown word, wrong length or checksum). Never contains the words themselves. */
    static class InvalidRecoveryKeyException extends IllegalArgumentException {
        InvalidRecoveryKeyException(String message) {
            super(message);
        }
    }

    static String encode(byte[] rawKey) {
        if (rawKey.length != KEY_LENGTH) {
            throw new IllegalArgumentException("key should be 64 bytes");
        }
        byte[] padded = Arrays.copyOf(rawKey, KEY_LENGTH + 2);
        try {
            long crc = crc32(rawKey);
            padded[KEY_LENGTH] = (byte) crc;
            padded[KEY_LENGTH + 1] = (byte) (crc >> 8);
            var sb = new StringBuilder();
            for (int i = 0; i < padded.length; i += 3) {
                int b1 = padded[i] & 0xFF;
                int b2 = padded[i + 1] & 0xFF;
                int b3 = padded[i + 2] & 0xFF;
                int first = (b1 << 4) | (b2 >> 4);
                int second = ((b2 & 0x0F) << 8) | b3;
                if (sb.length() > 0) {
                    sb.append(' ');
                }
                sb.append(WORDS.get(first)).append(' ').append(WORDS.get(second));
            }
            return sb.toString();
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    /**
     * @return the 64 byte raw masterkey
     * @throws InvalidRecoveryKeyException if the words are no valid recovery key
     */
    static byte[] decode(String recoveryKey) {
        var words = Arrays.stream(String.valueOf(recoveryKey).trim().toLowerCase(java.util.Locale.ROOT).split("\\s+"))
                .filter(w -> !w.isEmpty()).toList();
        if (words.size() != (KEY_LENGTH + 2) / 3 * 2) {
            throw new InvalidRecoveryKeyException("A recovery key has 44 words, this one has " + words.size() + ".");
        }
        byte[] padded = new byte[KEY_LENGTH + 2];
        try {
            for (int i = 0; i < words.size(); i += 2) {
                Integer first = INDICES.get(words.get(i));
                Integer second = INDICES.get(words.get(i + 1));
                if (first == null || second == null) {
                    throw new InvalidRecoveryKeyException("Word " + (first == null ? i + 1 : i + 2) + " of the recovery key is not in the word list.");
                }
                int o = i / 2 * 3;
                padded[o] = (byte) (first >> 4);
                padded[o + 1] = (byte) (((first & 0x0F) << 4) | (second >> 8));
                padded[o + 2] = (byte) second.intValue();
            }
            byte[] rawKey = Arrays.copyOf(padded, KEY_LENGTH);
            long crc = crc32(rawKey);
            if (padded[KEY_LENGTH] != (byte) crc || padded[KEY_LENGTH + 1] != (byte) (crc >> 8)) {
                Arrays.fill(rawKey, (byte) 0);
                throw new InvalidRecoveryKeyException("The recovery key is not valid (checksum mismatch) - check for typos.");
            }
            return rawKey;
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    private static long crc32(byte[] data) {
        var crc = new CRC32();
        crc.update(data);
        return crc.getValue();
    }
}
