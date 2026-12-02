package org.cryptomator.cli;

import org.cryptomator.cryptofs.VaultKeyInvalidException;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.CharBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.Callable;

@Command(name = "recover",
        header = "Sets a new passphrase with the recovery key",
        description = {
                "Sets a new passphrase for a vault whose passphrase is lost, using its recovery key (44 words, from the desktop app "
                        + "or 'show-recovery-key'). Same as 'Recover Existing Vault' / 'Forgot password' in the desktop app.",
                "The recovery key is checked against the vault before anything is changed. Unless --no-backup is given, the old "
                        + "masterkey file is kept next to it (masterkey.cryptomator.<hash>.bkup)."
        },
        parameterListHeading = "%nParameters:%n",
        headerHeading = "Usage:%n%n",
        synopsisHeading = "%n",
        descriptionHeading = "%nDescription:%n%n",
        optionListHeading = "%nOptions:%n",
        mixinStandardHelpOptions = true)
public class Recover implements Callable<Integer> {

    private static final Logger LOG = LoggerFactory.getLogger(Recover.class);
    private static final int VAULT_FORMAT = 8;
    private static final int DEFAULT_MASTERKEY_FILE_VERSION = 999; // what format 8 vaults store in masterkey.cryptomator

    @Mixin
    LoggingMixin loggingMixin;

    @Parameters(index = "0", paramLabel = "/path/to/vaultDirectory", description = "Path to the vault directory")
    Path pathToVault;

    @ArgGroup(multiplicity = "1", heading = "%nRecovery key (exactly one):%n")
    RecoveryKeySource recoveryKeySource;

    @ArgGroup(multiplicity = "1", heading = "%nNew passphrase (exactly one):%n")
    NewPasswordSource newPasswordSource;

    @Option(names = "--no-backup", description = "Do not keep a backup of the old masterkey file.")
    boolean noBackup = false;

    static class RecoveryKeySource {
        @Option(names = "--recovery-key:stdin", paramLabel = "Recovery key", description = "Recovery key, read from STDIN", interactive = true)
        char[] stdin = null;

        @Option(names = "--recovery-key:env", description = "Name of the environment variable containing the recovery key")
        String env = null;

        @Option(names = "--recovery-key:file", description = "Path of the file containing the recovery key")
        Path file = null;

        String read() throws IOException {
            if (stdin != null) {
                try {
                    return new String(stdin);
                } finally {
                    Arrays.fill(stdin, ' ');
                }
            } else if (env != null) {
                var v = System.getenv(env);
                if (v == null) {
                    throw new PasswordSource.ReadingEnvironmentVariableFailedException("Environment variable " + env + " is not defined.");
                }
                return v;
            } else {
                try (var p = PasswordSource.readPassphraseFromFile(file)) {
                    return new String(p.content());
                }
            }
        }
    }

    @Override
    public Integer call() throws Exception {
        var csprng = SecureRandom.getInstanceStrong();
        var masterkeyFile = ChangePassword.locateMasterkeyFile(pathToVault);
        var config = Unlock.readConfigFromStorage(pathToVault);

        byte[] rawKey;
        try {
            rawKey = RecoveryKey.decode(recoveryKeySource.read());
        } catch (RecoveryKey.InvalidRecoveryKeyException e) {
            LOG.error("{} Nothing was changed.", e.getMessage());
            return 1;
        }
        byte[] newContent = null;
        try (var masterkey = new Masterkey(Arrays.copyOf(rawKey, rawKey.length))) {
            try {
                config.verify(rawKey, VAULT_FORMAT);
            } catch (VaultKeyInvalidException e) {
                LOG.error("This recovery key belongs to a different vault. Nothing was changed.");
                return 1;
            }
            try (var newPassphrase = newPasswordSource.readPassphrase()) {
                newPasswordSource.confirmPassphrase();
                PasswordSource.checkMinimumLength(newPassphrase.content());
                var access = new MasterkeyFileAccess(new byte[0], csprng);
                int version = DEFAULT_MASTERKEY_FILE_VERSION;
                if (Files.exists(masterkeyFile)) {
                    byte[] old = Files.readAllBytes(masterkeyFile);
                    try {
                        version = MasterkeyFileAccess.readAllegedVaultVersion(old);
                    } catch (IOException e) {
                        LOG.debug("Old masterkey file unreadable, using version {}", version);
                    }
                    if (!noBackup) {
                        LOG.info("Backup of the old masterkey file written to {}", ChangePassword.backupMasterkeyFile(masterkeyFile, old));
                    }
                }
                var bytes = new ByteArrayOutputStream();
                access.persist(masterkey, bytes, CharBuffer.wrap(newPassphrase.content()), version);
                newContent = bytes.toByteArray();
                ChangePassword.writeAtomically(masterkeyFile, newContent);
                try (var check = access.load(masterkeyFile, CharBuffer.wrap(newPassphrase.content()))) {
                    if (!Arrays.equals(check.getEncoded(), rawKey)) {
                        throw new IOException("Verification of the new masterkey file failed.");
                    }
                }
            }
        } finally {
            Arrays.fill(rawKey, (byte) 0);
            if (newContent != null) {
                Arrays.fill(newContent, (byte) 0);
            }
        }
        LOG.info("New passphrase set for vault {}.", pathToVault);
        return 0;
    }
}
