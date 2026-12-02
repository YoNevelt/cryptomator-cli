package org.cryptomator.cli;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class NewPasswordSourceTest {

    private static final String PASSPHRASE = "n3w-sw0rdfish-äöü";

    @TempDir
    Path tmp;

    @Test
    @DisplayName("readPassphrase fails if no source is specified")
    void readPassphraseFailsIfNoSourceIsSpecified() {
        assertThrows(IllegalStateException.class, new NewPasswordSource()::readPassphrase);
    }

    @Test
    @DisplayName("readPassphrase returns the stdin input")
    void readPassphraseReturnsStdinInput() throws IOException {
        var source = new NewPasswordSource();
        source.passphraseStdin = PASSPHRASE.toCharArray();

        try (var passphrase = source.readPassphrase()) {
            assertArrayEquals(PASSPHRASE.toCharArray(), passphrase.content());
        }
    }

    @Test
    @DisplayName("readPassphrase reads from an environment variable")
    void readPassphraseReadsFromEnvironmentVariable() throws IOException {
        var source = new NewPasswordSource();
        source.passphraseEnvironmentVariable = "JAVA_HOME";

        try (var passphrase = source.readPassphrase()) {
            assertArrayEquals(System.getenv("JAVA_HOME").toCharArray(), passphrase.content());
        }
    }

    @Test
    @DisplayName("readPassphrase reads a file with CRLF line ending")
    void readPassphraseReadsFile() throws IOException {
        var source = new NewPasswordSource();
        source.passphraseFile = Files.writeString(tmp.resolve("new.txt"), PASSPHRASE + "\r\n");

        try (var passphrase = source.readPassphrase()) {
            assertArrayEquals(PASSPHRASE.toCharArray(), passphrase.content());
        }
    }

    @Test
    @DisplayName("confirmPassphrase is skipped without an interactive console")
    void confirmPassphraseIsSkippedWithoutConsole() {
        var source = new NewPasswordSource();
        source.passphraseStdin = PASSPHRASE.toCharArray();

        assertDoesNotThrow(source::confirmPassphrase);
    }
}
