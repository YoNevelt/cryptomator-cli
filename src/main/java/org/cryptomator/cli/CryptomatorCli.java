package org.cryptomator.cli;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.ParseResult;
import picocli.CommandLine.RunLast;

@Command(name = "cryptomator-cli",
        mixinStandardHelpOptions = true,
        version = "${org.cryptomator.cli.version}",
        description = "Manage Cryptomator vaults from the command line.",
        subcommands = {Create.class, ChangePassword.class, ShowRecoveryKey.class, Recover.class, Unlock.class, NasMount.class, ListMounters.class, CommandLine.HelpCommand.class})
public class CryptomatorCli {

    private static final Logger LOG = LoggerFactory.getLogger(CryptomatorCli.class);

    static {
        System.getProperties().putIfAbsent("org.cryptomator.cli.version", "SNAPSHOT");
    }

    @Mixin
    LoggingMixin loggingMixin;

    private int executionStrategy(ParseResult parseResult) {
        if (loggingMixin.isVerbose) {
            activateVerboseMode();
        }
        return new RunLast().execute(parseResult); // default execution strategy
    }

    private void activateVerboseMode() {
        var logConfigurator = LogbackConfigurator.INSTANCE.get();
        if (logConfigurator == null) {
            throw new IllegalStateException("Logging is not configured.");
        }
        logConfigurator.switchToDebug();
        LOG.debug("Activated debug logging");
    }


    /**
     * Prints expected errors (wrong input, I/O problems, crypto errors) as a single line instead of a stack trace, unless verbose mode is active.
     */
    private int handleExecutionException(Exception ex, CommandLine cmd, ParseResult parseResult) throws Exception {
        boolean expected = ex instanceof PasswordSource.PasswordSourceException
                || ex instanceof java.io.IOException
                || ex instanceof org.cryptomator.cryptolib.api.CryptoException;
        if (!expected || loggingMixin.isVerbose) {
            throw ex; // picocli's default: print stack trace
        }
        var message = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
        if (ex instanceof java.nio.file.NoSuchFileException nsfe && nsfe.getReason() == null) {
            message = "File not found: " + nsfe.getFile();
        } else if (ex instanceof java.nio.file.FileAlreadyExistsException faee) {
            message = "Already exists: " + faee.getFile();
        } else if (ex instanceof org.cryptomator.cryptolib.api.InvalidPassphraseException) {
            message = "Wrong passphrase.";
        }
        cmd.getErr().println(cmd.getColorScheme().errorText("Error: " + message + " (use -v for details)"));
        return cmd.getCommandSpec().exitCodeOnExecutionException();
    }

    public static void main(String... args) {
        // With piped input, make sure every interactive option only consumes its own line (see LineByLineInputStream).
        if (System.console() == null || !System.console().isTerminal()) {
            System.setIn(new LineByLineInputStream(System.in));
        }
        var app = new CryptomatorCli();
        int exitCode = new CommandLine(app)
                .setPosixClusteredShortOptionsAllowed(false)
                .setExecutionStrategy(app::executionStrategy)
                .setExecutionExceptionHandler(app::handleExecutionException)
                .execute(args);
        System.exit(exitCode);
    }
}
