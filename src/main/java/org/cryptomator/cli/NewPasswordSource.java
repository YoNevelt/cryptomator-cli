package org.cryptomator.cli;

import picocli.CommandLine;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Source of a <em>new</em> passphrase, e.g. for changing the passphrase of a vault.
 * <p>
 * Offers the same input channels as {@link PasswordSource}, but under distinct option names, so that both can be used in the same command.
 */
public class NewPasswordSource {

    @CommandLine.Option(names = {"--new-password:stdin"}, paramLabel = "New passphrase", description = "New passphrase, read from STDIN", interactive = true)
    char[] passphraseStdin = null;

    @CommandLine.Option(names = "--new-password:env", description = "Name of the environment variable containing the new passphrase")
    String passphraseEnvironmentVariable = null;

    @CommandLine.Option(names = "--new-password:file", description = "Path of the file containing the new passphrase. The password file must be utf-8 encoded")
    Path passphraseFile = null;

    PasswordSource.Passphrase readPassphrase() throws IOException {
        if (passphraseStdin != null) {
            System.out.println("\n"); //otherwise other output might not be clearly separated on the console
            return new PasswordSource.Passphrase(passphraseStdin);
        } else if (passphraseEnvironmentVariable != null) {
            return PasswordSource.readPassphraseFromEnvironment(passphraseEnvironmentVariable);
        } else if (passphraseFile != null) {
            return PasswordSource.readPassphraseFromFile(passphraseFile);
        }
        throw new IllegalStateException("New passphrase source not specified, but required.");
    }

    void confirmPassphrase() {
        PasswordSource.confirmInteractivePassphrase(passphraseStdin, "Confirm new passphrase: ");
    }
}
