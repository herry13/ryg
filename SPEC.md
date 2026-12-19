# ryg: MVP spec

## Goal

Local CLI that stores username/password pairs in one encrypted file, unlocked by a master password and, optionally, a key file.

## Scope

In: `add`, `get`, `list`, `delete`, `generate`, `passwd`, `login`/`logout` (macOS Keychain), one vault file, one master password, optional key file.
Out: TOTP, auto-lock, sync, GUI, multi-vault, edit command. See TODO.

## CLI

`ryg [--file <path>] [--keyfile <path>] <command>`

- `--file`: vault path, default `vault.bin`.
- `--keyfile` (or env `RYG_KEYFILE`): key file, see Crypto. Required for a vault created with one, refused for a vault created without one.

| Command | Behaviour |
|---|---|
| `add <name> <user> [-g[=LEN]] [-y]` | Prompts master password, then item password twice (must match, else `passwords differ`). With `-g`/`--generate` it skips the item prompts and stores a random password (same generator and charset as `generate`, LEN 8 to 128, default 20; the value must be attached with `=`). The password is not printed; read it with `get`. Creates the vault if the file is missing; with `--keyfile` pointing at a missing file it also creates that key file. If the name already exists it asks `overwrite? [y/N]` first (before the item prompts); anything but `y` aborts with `not overwritten` and the vault is untouched. `-y`/`--yes` skips the question and overwrites. |
| `get <name> [--user\|--password] [-c]` | Prompts master password. Prints `user` then `password`, one per line, with a trailing newline. With `--user` or `--password` prints only that value with no trailing newline, for piping. The two flags conflict. `-c`/`--copy` puts the password (or the username with `--user`) on the system clipboard and prints nothing. It then waits 30 seconds (notice on stderr) (or until Ctrl-C) and clears the clipboard, unless its content changed meanwhile. Prompts go to the terminal, not stdout. Error `not found` if absent. |
| `generate [length]` | No master password, no file access. Prints a random password. Length 8 to 128, default 20. Charset: A-Z a-z 0-9 and `!@#$%^&*-_=+`. OS RNG with rejection sampling (no modulo bias). |
| `delete <name> [-y]` | Prompts master password. Error `not found` if absent. Otherwise asks `delete 'name'? [y/N]`; anything but `y` aborts with `not deleted` and the vault is untouched. `-y`/`--yes` skips the question. Then removes the item and saves. |
| `passwd [--new-keyfile <path>]` | Prompts the current master password (or uses the Keychain entry), then the new one twice (else `passwords differ`). Re-encrypts the vault with a fresh salt. With `--new-keyfile` the vault is re-encrypted with that key file (created if missing), which is also how a vault without a key file adopts one. Without it the current key file setting is kept. Replaces `<file>.bak` with the new file (the old one still opens with the OLD password) and deletes the Keychain entry. |
| `login [--hours N]` | macOS only. Prompts master password, checks it against the vault, then stores it in the login Keychain (service `ryg`, account = canonical vault path) with an expiry. N is 1 to 720, default 24. Fails with `wrong password or corrupt vault` (nothing stored) or `no vault yet, run add first`. |
| `logout` | Deletes the stored Keychain entry for this vault file. No error if none. |
| `list` | Prompts master password. Prints item names, sorted. |

Order for an existing vault: the key file and vault header are checked first, so a missing, unneeded or unreadable `--keyfile` is reported before any password prompt.

Every command except `generate`, `login` and `logout` then tries the Keychain entry: if it exists, is unexpired and decrypts the vault, the master password prompt is skipped. An expired entry is deleted. An entry that no longer decrypts with the right key file (master password changed) is deleted and the normal prompt is used. An entry is kept when only the key file is missing. On other platforms there is no Keychain and the prompt always appears.

On creation, `add` asks for the master password twice. `get` and `list` on a missing file fail with `no vault yet, run add first`.
Errors print to stderr and exit non-zero.

## Data model

Plaintext: JSON object `name -> [user, password]` (`BTreeMap<String, (String, Zeroizing<String>)>`; item passwords are wiped when dropped).

## File format

`magic(4) "RYG1" | flags(4) | m(4) | t(4) | p(4) | salt(16) | nonce(24) | ciphertext`. The numbers are little-endian u32. `m`, `t`, `p` are the Argon2 costs. `flags` bit 0 means a key file was used. The ciphertext includes the 16-byte Poly1305 tag.
The first 36 bytes (magic, flags, costs, salt) are the header and are authenticated as AAD, so changing any header byte makes opening fail.
Rejected before any hashing, and never overwritten:
- wrong magic (including vaults from the first version, which had no header) or shorter than 76 bytes: `unsupported or corrupt vault`.
- unknown flag bits: `unsupported vault flags`.
- m above 1 GiB (1048576 KiB), t above 10 or p above 16 (the file is untrusted): `unsupported vault parameters`.
- key file needed but not given, or given but not needed: `this vault needs a key file, pass --keyfile` / `this vault has no key file, drop --keyfile`.

## Crypto

- KDF: Argon2id v1.3, m = 64 MiB, t = 3 passes, p = 4 lanes (RFC 9106 second recommended option), 32-byte key. Written into the file header, so the costs can be raised later without breaking old vaults.
- Key file (optional): exactly 32 random bytes in a file, created with mode 0600 and never overwritten. Its contents are the Argon2 secret input, so the key depends on both the master password and the file. A stolen vault file alone cannot be guessed offline. A missing key file for an existing vault is an error and never creates a new one.
- Cipher: XChaCha20-Poly1305 (`chacha20poly1305` 0.10).
- Salt and nonce: fresh from the OS RNG on every save.
- Memory: the derived key, the decrypted JSON buffer, the key file bytes, the master password and the stored item passwords are wiped when dropped (`zeroize`).
- Process hardening, best effort: core dumps are disabled (`RLIMIT_CORE` 0) and debugger attach is denied (macOS `PT_DENY_ATTACH`, Linux `PR_SET_DUMPABLE` 0). Root can bypass this.
- Wrong password and tampered file both fail authentication with `wrong password or corrupt vault`.

## Durability

- Commands that read, change and save (`add`, `delete`, `passwd`) take an exclusive lock on `<file>.lock` before reading the vault and hold it until they exit. A second one fails at once with `vault is in use by another ryg process`. Read-only commands take no lock: saves replace the file atomically.
- Save: copy the current file to `<file>.bak`, write `<file>.tmp` with mode 0600, fsync it, rename it over `<file>`, fsync the folder.
- `.bak` keeps exactly one previous version.

## Acceptance

- `seal` then `open` with the same password returns the same vault.
- `open` with a wrong password fails.
- `open` on a truncated file fails.
- Flipping any one of the 36 header bytes, or the last ciphertext byte, makes `open` fail.
- A file claiming an absurd Argon2 cost is refused before hashing.
- A file without the `RYG1` magic is refused (and `add` leaves it untouched).
- With a key file: opens with the same key file, fails with another one, and is refused with none. A vault without one is refused when a key file is given.
- A key file is created only on request, is 32 bytes, mode 0600, and a wrong-length file is refused.
- `write_vault` leaves the new content, the previous content in `.bak`, mode 0600 and no `.tmp`.
- A second lock on the same vault is refused until the first is released.
- `generate` returns the requested length using only charset characters.
- Keychain: an unexpired entry is used, an expired one is ignored and deleted, a stale one falls back to the prompt and is deleted, and a missing key file keeps the entry (macOS unit test).
- Covered by `cargo test`. CLI prompts are not covered (need a TTY).
- CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, `clippy -D warnings` and `cargo test` on macOS and Linux, and `cargo audit`.
- Release (same workflow): pushing a tag `v*` runs, after `test` and `audit` pass, a build per platform (`aarch64-apple-darwin` on macOS, `x86_64-unknown-linux-gnu` on Linux) with `cargo build --release --locked`. A tag that differs from the `Cargo.toml` version fails the build. Each build is packed as `ryg-<tag>-<target>.tar.gz` (binary, LICENSE, README). A final job (the only one with `contents: write`) adds `SHA256SUMS` and creates the GitHub release with generated notes. Release builds use `lto` and `strip`. Only first-party actions are used (checkout, upload and download artifact).

## Known limits

- No recovery: a lost master password or key file means a lost vault. Keep a copy of the key file apart from the vault.
- While logged in, the master password sits in the Keychain; any process running as you may be able to read it, and the vault is only as safe as your login. Default window is 24 hours.
- Unsigned dev builds change on every rebuild, so macOS may ask to allow Keychain access again.
- Item passwords print in plain text to the terminal.
- `--copy` blocks for 30 seconds. Ctrl-C, SIGTERM and SIGHUP end the wait early and still clear (same unchanged-content rule). SIGKILL or a power cut leaves the value on the clipboard.
- Clipboard-history apps may still keep the copied value.
- Zeroing is partial: copies made while parsing or printing JSON, values passed to the pasteboard or Keychain, and the `get_generic_password` buffer are not wiped. Memory is not locked, so it can reach swap.
- Vaults from the first version (no header) cannot be opened. Use the first commit to read them, then re-add the items.
- The lock file `<file>.lock` stays next to the vault (empty).
- `.bak` is one generation. A bug that saves a bad vault twice loses the good one.
- Process hardening does not stop root. `PT_DENY_ATTACH` also blocks your own debugger.
- Unaudited. Not for real passwords.

## TODO

Not done yet, in rough priority order:

1. Independent crypto review and a written threat model.
2. Fuzz `open()`/`header()` (`cargo fuzz`).
3. Enable or remove the key file on an existing vault without moving to a new one (`passwd` can only switch to another key file).
4. Touch ID gate on Keychain reads, and sign and notarize the macOS release binary (ends the Gatekeeper warning and the "allow access?" prompts).
5. Lock memory (`mlock`) and wipe the remaining copies listed under Known limits.
6. More than one backup generation.
7. Features: `edit`, import and export, search, notes and URL fields, TOTP.
8. CLI tests inside the repo (terminal scenarios currently live outside it) and Windows in CI.
9. Windows support (clipboard, secret storage).
10. `SECURITY.md` with a disclosure contact, a changelog, and an Intel macOS target.
11. Confirm with the employer that publishing this is allowed.
