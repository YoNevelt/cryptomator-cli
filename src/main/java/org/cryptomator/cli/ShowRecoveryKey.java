package org.cryptomator.cli;

import org.cryptomator.cryptolib.api.InvalidPassphraseException;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Parameters;

import java.nio.CharBuffer;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.Callable;

@Command(name = "show-recovery-key",
        header = "Shows the recovery key of a vault",
        description = {
                "Prints the recovery key of a vault: 44 words, the same as in the Cryptomator desktop app (Vault Options > Recovery Key).",
                "With the recovery key you can set a new passphrase if you forget the old one ('recover' command or the desktop app).",
                "Anyone who has it can open the vault - keep it somewhere safe and offline."
        },
        parameterListHeading = "%nParameters:%n",
        headerHeading = "Usage:%n%n",
        synopsisHeading = "%n",
        descriptionHeading = "%nDescription:%n%n",
        optionListHeading = "%nOptions:%n",
        mixinStandardHelpOptions = true)
public class ShowRecoveryKey implements Callable<Integer> {

    private static final Logger LOG = LoggerFactory.getLogger(ShowRecoveryKey.class);
    static final String OUTPUT_PREFIX = "Recovery key: ";

    @Mixin
    LoggingMixin loggingMixin;

    @Parameters(index = "0", paramLabel = "/path/to/vaultDirectory", description = "Path to the vault directory")
    Path pathToVault;

    @ArgGroup(multiplicity = "1")
    PasswordSource passwordSource;

    @Override
    public Integer call() throws Exception {
        var masterkeyFile = ChangePassword.locateMasterkeyFile(pathToVault);
        try (var passphrase = passwordSource.readPassphrase();
             var masterkey = new MasterkeyFileAccess(new byte[0], SecureRandom.getInstanceStrong()).load(masterkeyFile, CharBuffer.wrap(passphrase.content()))) {
            byte[] raw = masterkey.getEncoded();
            try {
                System.out.println(OUTPUT_PREFIX + RecoveryKey.encode(raw));
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        } catch (InvalidPassphraseException e) {
            LOG.error("Wrong passphrase.");
            return 1;
        }
        return 0;
    }
}
