package org.cryptomator.cli;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class PasswordSource {

    public static final Logger LOG = LoggerFactory.getLogger(PasswordSource.class);
    private static final int MAX_PASSPHRASE_FILE_SIZE = 5_000; //5KB
    static final int MIN_NEW_PASSPHRASE_LENGTH = 8; //same minimum as the Cryptomator desktop app

    @CommandLine.Option(names = {"--password:stdin"}, paramLabel = "Passphrase", description = "Passphrase, read from STDIN", interactive = true)
    char[] passphraseStdin = null;

    @CommandLine.Option(names = "--password:env", description = "Name of the environment variable containing the passphrase")
    String passphraseEnvironmentVariable = null;

    @CommandLine.Option(names = "--password:file", description = "Path of the file containing the passphrase. The password file must be utf-8 encoded")
    Path passphraseFile = null;

    Passphrase readPassphrase() throws IOException {
        if (passphraseStdin != null) {
            System.out.println("\n"); //otherwise other output might not be clearly separated on the console
            return new Passphrase(passphraseStdin);
        } else if (passphraseEnvironmentVariable != null) {
            return readPassphraseFromEnvironment(passphraseEnvironmentVariable);
        } else if (passphraseFile != null) {
            return readPassphraseFromFile(passphraseFile);
        }
        throw new IllegalStateException("Passphrase source not specified, but required.");
    }

    void confirmPassphrase() throws IOException {
        confirmInteractivePassphrase(passphraseStdin, "Confirm passphrase: ");
    }

    /**
     * Asks the user to type an interactively entered passphrase a second time and compares both inputs.
     *
     * @param typedPassphrase the passphrase entered interactively, or {@code null} if the passphrase came from a non-interactive source
     * @param prompt          the prompt shown for the confirmation input
     */
    static void confirmInteractivePassphrase(char[] typedPassphrase, String prompt) {
        // Don't confirm the passphrase if stdin is piped. Since JDK 22, System.console() also returns a non-null object for piped stdin, hence the additional isTerminal() check.
        if (typedPassphrase == null || System.console() == null || !System.console().isTerminal()) {
            return;
        }
        char[] confirmationInput = System.console().readPassword(prompt);
        if (confirmationInput == null) {
            throw new PassphraseNotConfirmedException("Passphrase confirmation failed (EOF reached).");
        }
        try (Passphrase confirmationPassphrase = new Passphrase(confirmationInput)) {
            System.out.println("\n");
            if (!Arrays.equals(typedPassphrase, confirmationPassphrase.content)) {
                throw new PassphraseNotConfirmedException("Passphrase does not match. Please try again.");
            }
        }
    }

    /**
     * Rejects passphrases that are too short to be set for a vault. Only meant for passphrases that are about to be <em>set</em>, not for unlocking.
     */
    static void checkMinimumLength(char[] newPassphrase) {
        if (newPassphrase.length < MIN_NEW_PASSPHRASE_LENGTH) {
            throw new PassphraseTooShortException("The passphrase must be at least " + MIN_NEW_PASSPHRASE_LENGTH + " characters long.");
        }
    }

    static Passphrase readPassphraseFromEnvironment(String environmentVariable) {
        LOG.debug("Reading passphrase from env variable '{}'", environmentVariable);
        var tmp = System.getenv(environmentVariable);
        if (tmp == null) {
            throw new ReadingEnvironmentVariableFailedException("Environment variable " + environmentVariable + " is not defined.");
        }
        char[] result = new char[tmp.length()];
        tmp.getChars(0, tmp.length(), result, 0);
        return new Passphrase(result);
    }

    static Passphrase readPassphraseFromFile(Path passphraseFile) throws ReadingFileFailedException {
        LOG.debug("Reading passphrase from file '{}'.", passphraseFile);
        byte[] fileContent = null;
        CharBuffer charWrapper = null;
        try {
            if (Files.size(passphraseFile) > MAX_PASSPHRASE_FILE_SIZE) {
                throw new ReadingFileFailedException("Password file is too big. Max supported size is " + MAX_PASSPHRASE_FILE_SIZE + " bytes.");
            }
            fileContent = Files.readAllBytes(passphraseFile);
            charWrapper = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(fileContent));
            //skips a UTF-8 byte order mark, as written by some Windows editors
            var start = charWrapper.position();
            if (charWrapper.limit() > start && charWrapper.get(start) == '﻿') {
                start++;
            }
            //strips a single trailing line break (LF or CRLF), since most files end with a new line
            var end = charWrapper.limit();
            if (end > start && charWrapper.get(end - 1) == '\n') {
                end--;
                if (end > start && charWrapper.get(end - 1) == '\r') {
                    end--;
                }
            }
            var length = end - start;
            if (length == 0) {
                throw new ReadingFileFailedException("Password file is empty.");
            }
            char[] content = new char[length];
            charWrapper.position(start);
            charWrapper.get(content);
            return new Passphrase(content);
        } catch (IOException e) {
            throw new ReadingFileFailedException(e);
        } finally {
            if (fileContent != null) {
                Arrays.fill(fileContent, (byte) 0);
            }
            if (charWrapper != null) {
                Arrays.fill(charWrapper.array(), (char) 0x00);
            }
        }
    }

    static class PasswordSourceException extends RuntimeException {
        PasswordSourceException(String msg) {
            super(msg);
        }

        PasswordSourceException(Throwable cause) {
            super(cause);
        }
    }

    static class ReadingFileFailedException extends PasswordSourceException {
        ReadingFileFailedException(Throwable e) {
            super(e);

        }

        public ReadingFileFailedException(String s) {
            super(s);
        }
    }

    static class ReadingEnvironmentVariableFailedException extends PasswordSourceException {
        ReadingEnvironmentVariableFailedException(String msg) {
            super(msg);
        }
    }

    static class PassphraseNotConfirmedException extends PasswordSourceException {
      PassphraseNotConfirmedException(String msg) {
        super(msg);
      }
    }

    static class PassphraseTooShortException extends PasswordSourceException {
        PassphraseTooShortException(String msg) {
            super(msg);
        }
    }

    record Passphrase(char[] content) implements AutoCloseable {

        @Override
        public void close() {
            Arrays.fill(content, (char) 0);
        }
    }

}
