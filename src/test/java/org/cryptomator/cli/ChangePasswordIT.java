package org.cryptomator.cli;

import org.cryptomator.cryptolib.api.InvalidPassphraseException;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.CharBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Integration tests for the {@code change-password} subcommand, run against the packaged app image.
 */
class ChangePasswordIT {

    private static final String OLD_PASSPHRASE = "correct-horse-battery-staple";
    // env vars are decoded with the platform locale, which may be ASCII-only on CI machines, so only use non-ASCII via STDIN (always UTF-8)
    private static final String NEW_PASSPHRASE = "tr0ub4dor-&-3";
    private static final String NEW_PASSPHRASE_NON_ASCII = "tr0ub4dor-&-3-äöü";
    private static final Map<String, String> ENV = Map.of("OLD_PW", OLD_PASSPHRASE, "NEW_PW", NEW_PASSPHRASE);

    @TempDir
    Path tmp;

    Path vaultPath;
    Path masterkeyFile;

    @BeforeEach
    void createVault() throws Exception {
        vaultPath = tmp.resolve("vault");
        masterkeyFile = vaultPath.resolve("masterkey.cryptomator");
        var result = CliApp.run(ENV, "create", "--password:env=OLD_PW", vaultPath.toString());
        assertEquals(0, result.exitCode(), result.output());
    }

    @Test
    @DisplayName("change-password re-encrypts the masterkey with the new passphrase and keeps a backup")
    void changePasswordChangesPassphrase() throws Exception {
        var keyBefore = loadKey(masterkeyFile, OLD_PASSPHRASE);

        var result = CliApp.run(ENV, "change-password", "--password:env=OLD_PW", "--new-password:env=NEW_PW", vaultPath.toString());

        assertEquals(0, result.exitCode(), result.output());
        assertArrayEquals(keyBefore, loadKey(masterkeyFile, NEW_PASSPHRASE), "masterkey itself must not change");
        assertThrows(InvalidPassphraseException.class, () -> loadKey(masterkeyFile, OLD_PASSPHRASE));
        var backups = backups();
        assertEquals(1, backups.length);
        assertDoesNotThrow(() -> loadKey(backups[0], OLD_PASSPHRASE));
    }

    @Test
    @DisplayName("change-password reads old and new passphrase from piped STDIN")
    void changePasswordReadsBothPassphrasesFromStdin() throws Exception {
        var result = CliApp.runWithInput(Map.of(), OLD_PASSPHRASE + "\n" + NEW_PASSPHRASE_NON_ASCII + "\n", "change-password", "--password:stdin", "--new-password:stdin", "--no-backup", vaultPath.toString());

        assertEquals(0, result.exitCode(), result.output());
        assertDoesNotThrow(() -> loadKey(masterkeyFile, NEW_PASSPHRASE_NON_ASCII));
        assertEquals(0, backups().length, "--no-backup must not write a backup");
    }

    @Test
    @DisplayName("change-password fails and changes nothing with a wrong current passphrase")
    void changePasswordFailsWithWrongPassphrase() throws Exception {
        var before = Files.readAllBytes(masterkeyFile);

        var result = CliApp.run(Map.of("OLD_PW", "wrong passphrase", "NEW_PW", NEW_PASSPHRASE), "change-password", "--password:env=OLD_PW", "--new-password:env=NEW_PW", vaultPath.toString());

        assertNotEquals(0, result.exitCode(), result.output());
        assertArrayEquals(before, Files.readAllBytes(masterkeyFile));
        assertEquals(0, backups().length);
    }

    @Test
    @DisplayName("change-password rejects a too short new passphrase")
    void changePasswordRejectsShortPassphrase() throws Exception {
        var before = Files.readAllBytes(masterkeyFile);

        var result = CliApp.run(Map.of("OLD_PW", OLD_PASSPHRASE, "NEW_PW", "short"), "change-password", "--password:env=OLD_PW", "--new-password:env=NEW_PW", vaultPath.toString());

        assertNotEquals(0, result.exitCode(), result.output());
        assertArrayEquals(before, Files.readAllBytes(masterkeyFile));
    }

    private static byte[] loadKey(Path file, String passphrase) throws IOException {
        try (var key = new MasterkeyFileAccess(new byte[0], new SecureRandom()).load(file, CharBuffer.wrap(passphrase))) {
            return key.getEncoded();
        }
    }

    private Path[] backups() throws IOException {
        try (Stream<Path> files = Files.list(vaultPath)) {
            return files.filter(p -> p.getFileName().toString().matches("masterkey\\.cryptomator\\.[0-9A-F]{8}\\.bkup")).toArray(Path[]::new);
        }
    }
}
