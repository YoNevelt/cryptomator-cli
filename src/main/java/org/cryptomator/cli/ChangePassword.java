package org.cryptomator.cli;

import org.cryptomator.cryptolib.api.InvalidPassphraseException;
import org.cryptomator.cryptolib.api.MasterkeyLoadingFailedException;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.IOException;
import java.net.URI;
import java.nio.CharBuffer;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.Callable;

@Command(
        name = "change-password",
        header = "Changes the passphrase of a vault",
        description = {
                "Changes the passphrase of an existing cryptomator vault (vault format 8, masterkey file based).",
                "Only the masterkey file is re-encrypted with the new passphrase; the vault content is not touched.",
                "Unless --no-backup is given, a copy of the old masterkey file is kept next to it (masterkey.cryptomator.<hash>.bkup). "
                        + "That copy can still be unlocked with the OLD passphrase, so delete it once you have confirmed the new one works if the old passphrase was compromised."
        },
        parameterListHeading = "%nParameters:%n",
        headerHeading = "Usage:%n%n",
        synopsisHeading = "%n",
        descriptionHeading = "%nDescription:%n%n",
        optionListHeading = "%nOptions:%n",
        mixinStandardHelpOptions = true)
public class ChangePassword implements Callable<Integer> {

    private static final Logger LOG = LoggerFactory.getLogger(ChangePassword.class);
    private static final byte[] PEPPER = new byte[0];
    private static final String MASTERKEY_FILE_NAME = "masterkey.cryptomator";
    private static final String MASTERKEY_FILE_SCHEME = "masterkeyfile";
    private static final String BACKUP_SUFFIX = ".bkup";

    @Mixin
    LoggingMixin loggingMixin;

    @Parameters(
            index = "0",
            paramLabel = "/path/to/vaultDirectory",
            description = "Path to the vault directory")
    Path pathToVault;

    @ArgGroup(multiplicity = "1", heading = "%nCurrent passphrase (exactly one):%n")
    PasswordSource oldPasswordSource;

    @ArgGroup(multiplicity = "1", heading = "%nNew passphrase (exactly one):%n")
    NewPasswordSource newPasswordSource;

    @Option(names = "--no-backup", description = "Do not keep a backup of the old masterkey file.")
    boolean noBackup = false;

    @Override
    public Integer call() throws Exception {
        var csprng = SecureRandom.getInstanceStrong();
        var masterkeyFile = locateMasterkeyFile(pathToVault);
        var masterkeyFileAccess = new MasterkeyFileAccess(PEPPER, csprng);

        byte[] oldFileContent = Files.readAllBytes(masterkeyFile);
        byte[] newFileContent = null;
        try (var oldPassphrase = oldPasswordSource.readPassphrase()) {
            try {
                // check the current passphrase first, so that a typo gives a clear error before anything else happens
                try (var ignored = masterkeyFileAccess.load(masterkeyFile, CharBuffer.wrap(oldPassphrase.content()))) {
                    LOG.debug("Current passphrase verified.");
                }
            } catch (InvalidPassphraseException e) {
                LOG.error("The current passphrase is wrong. Nothing was changed.");
                return 1;
            }

            try (var newPassphrase = newPasswordSource.readPassphrase()) {
                newPasswordSource.confirmPassphrase();
                PasswordSource.checkMinimumLength(newPassphrase.content());
                if (Arrays.equals(oldPassphrase.content(), newPassphrase.content())) {
                    LOG.error("The new passphrase is identical to the current one. Nothing was changed.");
                    return 1;
                }

                newFileContent = masterkeyFileAccess.changePassphrase(oldFileContent, CharBuffer.wrap(oldPassphrase.content()), CharBuffer.wrap(newPassphrase.content()));

                if (!noBackup) {
                    var backup = backupMasterkeyFile(masterkeyFile, oldFileContent);
                    LOG.info("Backup of the old masterkey file written to {}", backup);
                }
                writeAtomically(masterkeyFile, newFileContent);

                // verify that the vault can be unlocked with the new passphrase, otherwise restore the old file
                try (var ignored = masterkeyFileAccess.load(masterkeyFile, CharBuffer.wrap(newPassphrase.content()))) {
                    LOG.debug("New masterkey file verified.");
                } catch (MasterkeyLoadingFailedException e) {
                    LOG.error("Verification of the new masterkey file failed. Restoring the old one.", e);
                    writeAtomically(masterkeyFile, oldFileContent);
                    return 1;
                }
            }
        } finally {
            Arrays.fill(oldFileContent, (byte) 0);
            if (newFileContent != null) {
                Arrays.fill(newFileContent, (byte) 0);
            }
        }

        LOG.info("Passphrase of vault {} changed successfully.", pathToVault);
        return 0;
    }

    /**
     * Determines the masterkey file of the vault from the key id stored in the vault config.
     */
    static Path locateMasterkeyFile(Path vaultPath) throws IOException {
        URI keyId;
        try {
            keyId = Unlock.readConfigFromStorage(vaultPath).getKeyId();
        } catch (NoSuchFileException e) {
            throw new IOException("No vault config found at " + e.getFile() + ". Is " + vaultPath + " a Cryptomator vault of format 8?", e);
        }

        String fileName = MASTERKEY_FILE_NAME;
        if (keyId != null) {
            if (!MASTERKEY_FILE_SCHEME.equalsIgnoreCase(keyId.getScheme())) {
                throw new IOException("The vault does not use a passphrase-protected masterkey file (key id '" + keyId + "'). Its passphrase cannot be changed here.");
            }
            fileName = keyId.getSchemeSpecificPart();
        }

        var vaultDir = vaultPath.toAbsolutePath().normalize();
        var masterkeyFile = vaultDir.resolve(fileName).normalize();
        if (!vaultDir.equals(masterkeyFile.getParent())) {
            throw new IOException("Refusing to use masterkey file outside of the vault directory: " + masterkeyFile);
        }
        if (!Files.isRegularFile(masterkeyFile)) {
            throw new NoSuchFileException(masterkeyFile.toString(), null, "Masterkey file not found");
        }
        return masterkeyFile;
    }

    static Path backupMasterkeyFile(Path masterkeyFile, byte[] content) throws IOException {
        String hash;
        try {
            var digest = MessageDigest.getInstance("SHA-256").digest(content);
            hash = HexFormat.of().withUpperCase().formatHex(digest, 0, 4);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Every JVM must support SHA-256", e);
        }
        var backup = masterkeyFile.resolveSibling(masterkeyFile.getFileName() + "." + hash + BACKUP_SUFFIX);
        if (Files.exists(backup) && Arrays.equals(Files.readAllBytes(backup), content)) {
            return backup; // identical backup already present
        }
        writeAtomically(backup, content);
        return backup;
    }

    /**
     * Writes the content to a temporary file next to the target and moves it over the target,
     * so that the target is never left half written.
     */
    static void writeAtomically(Path target, byte[] content) throws IOException {
        var tmp = target.resolveSibling(target.getFileName() + ".tmp-" + Long.toHexString(System.nanoTime()));
        try {
            Files.write(tmp, content, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.SYNC);
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
