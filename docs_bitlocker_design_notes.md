# BitLocker implementation notes

## Selected implementation path

The web application will use `cryptsetup` with the `bitlk` device type as the primary backend. The documented workflow is `cryptsetup open --type bitlk <device> <mapping-name>`, which creates a read-only-capable device-mapper node at `/dev/mapper/<mapping-name>` after a valid BitLocker password or recovery passphrase is supplied.

The application will pass the authorized secret only through subprocess standard input. It must not place a password or recovery key on a command line, in a log, in an API response, or in persistent configuration. The decrypted mapper node is then offered as an explicit virtual imaging source. Imaging that node produces an unencrypted logical image; imaging the original source preserves the encrypted BitLocker data.

## Detection and cleanup

`cryptsetup bitlkDump <device>` provides a non-mutating BitLocker recognition check. The API will use it to mark full devices and partitions that are BitLocker containers. Every mapper created by the application will use a generated, namespaced mapping name, be recorded only in process memory, and be closed using `cryptsetup close` after an explicit user action or service shutdown. The source is never opened read-write.

## Compatibility and fallback

Current cryptsetup documentation states that BitLocker and BitLocker To Go partitions can be mapped through the native Linux kernel API, with password or recovery passphrase support. The project will surface a clear prerequisite error when `cryptsetup` or its `bitlk` support is unavailable. No brute force, TPM, SmartCard, startup-key, FVEK, VMK, or encryption-bypass workflow will be added.

## Sources

- https://man7.org/linux/man-pages/man8/cryptsetup.8.html
- https://man.archlinux.org/man/cryptsetup.8.en
- https://www.kali.org/tools/dislocker/
- https://linux.die.net/man/1/dislocker
