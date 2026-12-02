package org.cryptomator.cli;

import com.google.common.hash.Hashing;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

class RecoveryKeyTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The desktop app's algorithm (RecoveryKeyFactory.createRecoveryKey + WordEncoder.encodePadded), kept as close to the original as possible. */
    private static String desktopEncode(byte[] rawKey) throws Exception {
        List<String> words;
        try (var r = new BufferedReader(new InputStreamReader(RecoveryKey.class.getResourceAsStream("4096words_en.txt"), StandardCharsets.US_ASCII))) {
            words = r.lines().limit(4096).toList();
        }
        byte[] input = Arrays.copyOf(rawKey, 66);
        Hashing.crc32().hashBytes(rawKey).writeBytesTo(input, 64, 2);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length; i += 3) {
            byte b1 = input[i];
            byte b2 = input[i + 1];
            byte b3 = input[i + 2];
            int firstWordIndex = (0xFF0 & (b1 << 4)) + (0x00F & (b2 >> 4));
            int secondWordIndex = (0xF00 & (b2 << 8)) + (0x0FF & b3);
            sb.append(words.get(firstWordIndex)).append(' ');
            sb.append(words.get(secondWordIndex)).append(' ');
        }
        sb.setLength(sb.length() - 1);
        return sb.toString();
    }

    private static byte[] randomKey() {
        byte[] key = new byte[64];
        RANDOM.nextBytes(key);
        return key;
    }

    @RepeatedTest(200)
    void sameAsDesktopApp() throws Exception {
        byte[] key = randomKey();
        Assertions.assertEquals(desktopEncode(key), RecoveryKey.encode(key));
    }

    @RepeatedTest(50)
    void roundTrip() {
        byte[] key = randomKey();
        String words = RecoveryKey.encode(key);
        Assertions.assertEquals(44, words.split(" ").length);
        Assertions.assertArrayEquals(key, RecoveryKey.decode(words));
        Assertions.assertArrayEquals(key, RecoveryKey.decode("  " + words.toUpperCase().replace(" ", "\n  ") + "\n"));
    }

    @Test
    void wrongWordIsRejected() {
        byte[] key = randomKey();
        var words = RecoveryKey.encode(key).split(" ");
        words[43] = words[43].equals(words[0]) ? words[1] : words[0]; // last word = checksum bits only
        Assertions.assertThrows(RecoveryKey.InvalidRecoveryKeyException.class, () -> RecoveryKey.decode(String.join(" ", words)));
    }

    @Test
    void unknownWordAndLengthAreRejected() {
        var words = RecoveryKey.encode(randomKey()).split(" ");
        words[0] = "notaword";
        Assertions.assertThrows(RecoveryKey.InvalidRecoveryKeyException.class, () -> RecoveryKey.decode(String.join(" ", words)));
        Assertions.assertThrows(RecoveryKey.InvalidRecoveryKeyException.class, () -> RecoveryKey.decode("one two three"));
    }
}
