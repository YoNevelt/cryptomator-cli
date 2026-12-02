package org.cryptomator.cli;

import org.cryptomator.cli.nasfuse.FuseSession;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoadingFailedException;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.CharBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.Callable;

@Command(name = "nas-mount",
        header = "Serves an unlocked vault on an already mounted FUSE device (for NAS devices)",
        description = {
                "Unlocks the vault and answers the Linux kernel's FUSE requests on standard input, which must be the "
                        + "FUSE device (/dev/fuse), already mounted by the caller - on a WD My Cloud the app's cm-run helper does that.",
                "This talks to the kernel directly, so it works without libfuse, with FUSE 2 kernels and on 32-bit ARM, "
                        + "where the normal 'unlock' command has no FUSE support.",
                "Runs until the file system is unmounted (umount <mountpoint>).",
                "Because standard input is the FUSE device, the passphrase cannot be read from stdin: use --password:file or --password:env."
        },
        parameterListHeading = "%nParameters:%n",
        headerHeading = "Usage:%n%n",
        synopsisHeading = "%n",
        descriptionHeading = "%nDescription:%n%n",
        optionListHeading = "%nOptions:%n",
        mixinStandardHelpOptions = true)
public class NasMount implements Callable<Integer> {

    private static final Logger LOG = LoggerFactory.getLogger(NasMount.class);
    private static final byte[] PEPPER = new byte[0];

    @Spec
    CommandLine.Model.CommandSpec spec;
    @Mixin
    LoggingMixin loggingMixin;

    @Parameters(index = "0", paramLabel = "/path/to/vaultDirectory", description = "Path to the vault directory")
    Path pathToVault;

    @ArgGroup(multiplicity = "1")
    PasswordSource passwordSource;

    @Option(names = "--uid", description = "Owner shown for every file (default: the user running this command)")
    Integer uid;

    @Option(names = "--gid", description = "Group shown for every file (default: the group running this command)")
    Integer gid;

    @Option(names = "--read-only", description = "Refuse every change")
    boolean readOnly;

    @Option(names = "--threads", description = "Requests handled at the same time (default: ${DEFAULT-VALUE})", defaultValue = "4")
    int threads;

    @Override
    public Integer call() throws Exception {
        if (passwordSource.passphraseStdin != null) {
            throw new CommandLine.ParameterException(spec.commandLine(), "--password:stdin cannot be used: standard input is the FUSE device.");
        }
        int ownUid = (Integer) Files.getAttribute(Path.of("/proc/self"), "unix:uid");
        int ownGid = (Integer) Files.getAttribute(Path.of("/proc/self"), "unix:gid");
        var options = new FuseSession.Options(uid != null ? uid : ownUid, gid != null ? gid : ownGid, readOnly, threads);

        var csprng = SecureRandom.getInstanceStrong();
        var masterkeyFile = ChangePassword.locateMasterkeyFile(pathToVault);
        var unverifiedConfig = Unlock.readConfigFromStorage(pathToVault);
        var props = CryptoFileSystemProperties.cryptoFileSystemProperties()
                .withKeyLoader(keyId -> loadMasterkey(masterkeyFile, csprng))
                .withShorteningThreshold(unverifiedConfig.allegedShorteningThreshold());
        if (readOnly) {
            props.withFlags(CryptoFileSystemProperties.FileSystemFlags.READONLY);
        }

        var fs = CryptoFileSystemProvider.newFileSystem(pathToVault, props.build());
        var root = fs.getPath("/");
        try (var s = Files.newDirectoryStream(root)) {
            s.iterator().hasNext(); // fails early if the vault can't be read
        }
        LOG.info("Vault {} unlocked{}.", pathToVault, readOnly ? " (read-only)" : "");

        var session = new FuseSession(root, pathToVault, options,
                new FileInputStream(FileDescriptor.in), new FileOutputStream(FileDescriptor.in));
        var shutdownHook = new Thread(() -> {
            session.shutdown();
            closeQuietly(fs);
        }, "nas-mount-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);
        try {
            session.run();
        } finally {
            closeQuietly(fs);
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException e) {
                // already shutting down
            }
        }
        LOG.info("Vault {} locked.", pathToVault);
        return 0;
    }

    private Masterkey loadMasterkey(Path masterkeyFile, SecureRandom csprng) {
        try (var passphrase = passwordSource.readPassphrase()) {
            return new MasterkeyFileAccess(PEPPER, csprng).load(masterkeyFile, CharBuffer.wrap(passphrase.content()));
        } catch (IOException e) {
            throw new MasterkeyLoadingFailedException("Unable to load key from file " + masterkeyFile + ": " + e.getMessage());
        }
    }

    private static void closeQuietly(AutoCloseable c) {
        try {
            c.close();
        } catch (Exception e) {
            LOG.warn("Closing the vault failed", e);
        }
    }
}
