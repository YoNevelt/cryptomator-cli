Cryptomator CLI for 32-bit ARM Linux (armv7l, hard-float) - e.g. WD My Cloud EX2 Ultra
=====================================================================================

Built from YoNevelt/cryptomator-cli with a trimmed Java 25 runtime (BellSoft Liberica, ARM 32-bit
hard-float). Nothing needs to be installed on the NAS - the runtime is included.

Requirements: armv7l CPU, glibc 2.18 or newer, zlib (libz.so.1). WD OS 5 has all of these.

On a WD My Cloud you normally don't use this archive directly: the "Cryptomator" dashboard app
(github.com/YoNevelt/wd-cloud-tools) contains it and does everything below from a web page.


Install by hand
---------------
Copy cryptomator-cli-armv7.tar.gz to the NAS and extract it ON THE NAS (keeps the permissions),
on the data volume, e.g. /mnt/HD/HD_a2/Nas_Prog/custom:

       tar -xzf cryptomator-cli-armv7.tar.gz
       ./cryptomator-cli/cryptomator-cli --version

Don't extract it to /tmp or to HD_a4 / HD_b4: those are mounted "noexec" on OS 5.


Commands
--------
  create              new vault (folder must not exist; passphrase at least 8 characters);
                      --print-recovery-key prints its recovery key
  change-password     new passphrase; keeps masterkey.cryptomator.<hash>.bkup (opens with the OLD one)
  show-recovery-key   prints the 44-word recovery key - the same as the desktop app's
  recover             new passphrase from the recovery key (when the passphrase is lost)
  nas-mount           serves an unlocked vault through FUSE - see below
  unlock              the upstream command; on this NAS it can only offer WebDAV (no jfuse for ARM32)

Passphrases: --password:stdin / --password:env=VAR / --password:file=PATH (and --new-password:...).
Several ":stdin" values can be piped in one per line. Help: cryptomator-cli <command> --help

Each command takes several seconds on the NAS CPU (the key derivation is deliberately slow). The first
run writes "app-cds.jsa" next to the launcher, a cache for faster starts; it is safe to delete.


nas-mount
---------
Cryptomator's own FUSE layer needs libfuse 3 and 64-bit CPUs. nas-mount instead answers the kernel's
FUSE requests itself, so it works with FUSE 2 kernels on 32-bit ARM. The caller must open /dev/fuse,
mount it, and pass it as standard input - as root, while nas-mount itself should run as the share user.
The dashboard app's helper "cm-run" does exactly that:

       printf '%s' "$PASSPHRASE" | cm-run --uid 1001 --gid 2002 --mount /mnt/cryptomator/MyVault \
           --fsname cryptomator:MyVault --state /tmp/myvault.state -- \
           /path/to/cryptomator-cli nas-mount --password:file=/proc/self/fd/3 /shares/Private/MyVault

Lock the vault again with:  umount /mnt/cryptomator/MyVault


Remove
------
Delete the cryptomator-cli folder. Nothing else was changed on the NAS.
