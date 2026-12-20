# ryg: MVP spec

## Goal

Local CLI that stores logins (username, password, optional URL, note and TOTP secret) in one encrypted file, unlocked by a master password and, optionally, a key file.

## Scope

In: `add`, `get`, `list`, `delete`, `generate`, `passwd`, `unlock`/`lock` (macOS Keychain), `export`/`import` (JSON and CSV), optional URL, note and TOTP secret per item (current code with `get --totp`), one vault file, one master password, optional key file.
Out: HOTP and Steam codes, auto-lock, sync, GUI, multi-vault, edit command. See TODO.

## CLI

`ryg [--file <path>] [--keyfile <path>] <command>`

- `--file`: vault path, default `~/.ryg/vault.bin` (`$HOME`); the folder is created with mode 0700 on the first `add`.
- `--keyfile` (or env `RYG_KEYFILE`): key file, see Crypto. Required for a vault created with one, refused for a vault created without one.

| Command | Behaviour |
|---|---|
| `add <name> <user> [-g[=LEN]] [-y] [--url <url>] [--notes] [--totp]` | Prompts master password, then item password twice (must match, else `passwords differ`). With `-g`/`--generate` it skips the item prompts and stores a random password (same generator and charset as `generate`, LEN 8 to 128, default 20; the value must be attached with `=`). The password is not printed; read it with `get`. `--url` stores a URL. `--notes` prompts for a note: hidden, one line at a time (so a paste works), ended by an empty line, so a typed note cannot contain an empty line itself. `--totp` prompts (hidden, after the note) for a base32 secret or an `otpauth://totp/` URI and refuses anything that does not parse, before the vault is touched. Both replace what an overwritten item had. Creates the vault if the file is missing; with `--keyfile` pointing at a missing file it also creates that key file. If the name already exists it asks `overwrite? [y/N]` first (before the item prompts); anything but `y` aborts with `not overwritten` and the vault is untouched. `-y`/`--yes` skips the question and overwrites. |
| `get <name> [--user\|--password\|--url\|--notes\|--totp] [-c]` | Prompts master password. Prints `user` then `password`, one per line, with a trailing newline. With `--user`, `--password`, `--url`, `--notes` or `--totp` prints only that value with no trailing newline, for piping. The five flags conflict. `--totp` prints the current code (RFC 6238 from the system clock) and `valid for Ns` on stderr; error `no TOTP secret for this item` if there is none. The default output stays user and password only. `-c`/`--copy` puts the password (or the field chosen with `--user`, `--url`, `--notes` or `--totp`) on the system clipboard and prints nothing. It then waits 30 seconds (notice on stderr) (or until Ctrl-C) and clears the clipboard, unless its content changed meanwhile. Prompts go to the terminal, not stdout. Error `not found` if absent. |
| `generate [length]` | No master password, no file access. Prints a random password. Length 8 to 128, default 20. Charset: A-Z a-z 0-9 and `!@#$%^&*-_=+`. OS RNG with rejection sampling (no modulo bias). |
| `delete <name> [-y]` | Prompts master password. Error `not found` if absent. Otherwise asks `delete 'name'? [y/N]`; anything but `y` aborts with `not deleted` and the vault is untouched. `-y`/`--yes` skips the question. Then removes the item and saves. |
| `passwd [--new-keyfile <path> \| --no-keyfile]` | Prompts the current master password (or uses the Keychain entry), then the new one twice (else `passwords differ`). Re-encrypts the vault with a fresh salt. With `--new-keyfile` the vault is re-encrypted with that key file (created if missing), which is also how a vault without a key file adopts one. With `--no-keyfile` it is re-encrypted without one (the two flags conflict). With neither, the current key file setting is kept. Deletes `<file>.bak.1` and `.bak.2` and replaces `<file>.bak` with the new file (the older ones still open with the OLD password), and deletes the Keychain entry. |
| `unlock [--hours N]` | macOS only. Prompts master password, checks it against the vault, then stores it in the login Keychain (service `ryg`, account = canonical vault path) with an expiry. N is 1 to 720, default 24. Fails with `wrong password or corrupt vault` (nothing stored) or `no vault yet, run add first`. |
| `lock` | Deletes the stored Keychain entry for this vault file. No error if none. |
| `export <path> [--csv] [-y]` | Prompts master password. Asks `write ALL items, passwords included, unencrypted to <path>?` unless `-y`. Writes every item as JSON `name -> {"user","password","url","notes","totp"}` to a new file with mode 0600. An existing file is never overwritten (error `File exists`). With `--csv` the file is CSV with the header `name,url,username,password,note` (the Chrome and Edge layout), plus a last `totp` column only when some item has a TOTP secret, quoted per RFC 4180. Prints a reminder to delete it. |
| `import <path> [--csv] [-y]` | Prompts master password, then reads a JSON file in either item layout (so an export or a decrypted 0.1.x vault both work). With `--csv` it reads a CSV file with a header row instead: columns are found by name, case-insensitive (`name`/`title`, `username`/`user`/`login_username`, `password`/`login_password` are required; `url`/`login_uri`/`website`, `note`/`notes` and `totp`/`login_totp` optional; other columns are ignored, a UTF-8 BOM is accepted). A row with the wrong number of fields, an empty name, or invalid UTF-8 refuses the whole file. Repeated names (several accounts on one site) are kept as `name`, `name (2)`, `name (3)`. Creates the vault, its folder and a missing `--keyfile` like `add` does. Takes the vault lock. If any names already exist it asks `N existing item(s) will be overwritten, continue?` unless `-y`; anything but `y` aborts with `not imported` and the vault is untouched. A TOTP secret that does not parse (JSON or CSV) refuses the whole file. A malformed file changes nothing. |
| `list` | Prompts master password. Prints item names, sorted. |

Order for an existing vault: the key file and vault header are checked first, so a missing, unneeded or unreadable `--keyfile` is reported before any password prompt.

Every command except `generate`, `unlock` and `lock` then tries the Keychain entry: if it exists, is unexpired and decrypts the vault, the master password prompt is skipped. An expired entry is deleted. An entry that no longer decrypts with the right key file (master password changed) is deleted and the normal prompt is used. An entry is kept when only the key file is missing. On other platforms there is no Keychain and the prompt always appears.

On creation, `add` asks for the master password twice. `get` and `list` on a missing file fail with `no vault yet, run add first`.
Errors print to stderr and exit non-zero.

## Data model

Plaintext: JSON object `name -> item` (`BTreeMap<String, Item>`; item passwords, notes and TOTP secrets are wiped when dropped). An item is `[user, password]` while it has no URL, no note and no TOTP secret (the 0.1.x layout, so such a vault still opens there), otherwise `{"user", "password", "url", "notes", "totp"}`. `totp` holds what was entered: a base32 secret (case, spaces, dashes and `=` ignored; SHA-1, 6 digits, 30 s) or an `otpauth://totp/` URI, which may set `algorithm` (SHA1, SHA256, SHA512), `digits` (6 to 8) and `period`. Both layouts are read; missing `user` or `password` and unknown fields are refused.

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
- Memory: the derived key, the decrypted JSON buffer, the key file bytes, the master password and the stored item passwords and notes are wiped when dropped (`zeroize`) and, best effort, locked out of swap (`mlock`, see Known limits).
- Process hardening, best effort: core dumps are disabled (`RLIMIT_CORE` 0) and debugger attach is denied (macOS `PT_DENY_ATTACH`, Linux `PR_SET_DUMPABLE` 0). Root can bypass this.
- Wrong password and tampered file both fail authentication with `wrong password or corrupt vault`.

## Durability

- Commands that read, change and save (`add`, `delete`, `passwd`, `import`) take an exclusive lock on `<file>.lock` before reading the vault and hold it until they exit. A second one fails at once with `vault is in use by another ryg process`. Read-only commands take no lock: saves replace the file atomically.
- Save: shift `<file>.bak` to `.bak.1` and `.bak.1` to `.bak.2` (the old `.bak.2` is dropped), copy the current file to `<file>.bak`, write `<file>.tmp` with mode 0600, fsync it, rename it over `<file>`, fsync the folder.
- Three backups are kept: `.bak` (newest), `.bak.1`, `.bak.2`, so two bad saves in a row still leave a good copy. There is no setting for the number.

## Acceptance

- `seal` then `open` with the same password returns the same vault, including URL, notes and TOTP secret.
- TOTP: the RFC 6238 appendix B vectors for SHA-1, SHA-256 and SHA-512 (8 digits) and the 6 digit truncation; base32 and `otpauth://` parsing (settings, and refusal of HOTP, a missing secret, bad characters, 9 digits, period 0, MD5), and errors that never repeat the secret; a TOTP secret survives save, JSON and CSV export and import.
- Both item layouts are read; an item without URL, note and TOTP secret is written in the 0.1.x layout; incomplete items and unknown fields are refused. An export (JSON or CSV, including commas, quotes, line breaks, non-ASCII) reads back as the same vault. CSV import accepts a BOM, CRLF and other tools' column names, numbers repeated names, and refuses a missing column, short row, empty name, bad quoting or non-UTF-8 input.
- `passwd --no-keyfile` leaves a vault that opens without `--keyfile` (not covered by an automated test: it needs a terminal for the password prompts).
- `open` with a wrong password fails.
- `open` on a truncated file fails.
- Flipping any one of the 36 header bytes, or the last ciphertext byte, makes `open` fail.
- A file claiming an absurd Argon2 cost is refused before hashing.
- `parser_survives_garbage` (seeded, part of `cargo test`): 20,000 truncated, mutated or random inputs never panic `header()` or get costs above the caps through; cut or flipped bytes after the costs make `open()` fail cleanly.
- A file without the `RYG1` magic is refused (and `add` leaves it untouched).
- With a key file: opens with the same key file, fails with another one, and is refused with none. A vault without one is refused when a key file is given.
- A key file is created only on request, is 32 bytes, mode 0600, and a wrong-length file is refused.
- `write_vault` leaves the new content, the previous content in `.bak` (and the three before it shifted to `.bak.1`, `.bak.2`, the oldest dropped), mode 0600 and no `.tmp`. `passwd` keeps only the newest backup.
- A second lock on the same vault is refused until the first is released.
- `pin` (`mlock`) never panics on empty, small or 1 MiB buffers, even when the OS refuses. That pages really get locked is not tested.
- `generate` returns the requested length using only charset characters.
- Keychain: an unexpired entry is used, an expired one is ignored and deleted, a stale one falls back to the prompt and is deleted, and a missing key file keeps the entry (macOS unit test).
- Covered by `cargo test`. CLI prompts are not covered (need a TTY).
- CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, `clippy -D warnings` and `cargo test` on macOS and Linux, and `cargo audit`.
- Release (same workflow): pushing a tag `v*` runs, after `test` and `audit` pass, a build per platform (`aarch64-apple-darwin` on macOS, `x86_64-unknown-linux-gnu` on Linux) with `cargo build --release --locked`. A tag that differs from the `Cargo.toml` version fails the build. Each build is packed as `ryg-<tag>-<target>.tar.gz` (binary, LICENSE, README). A final job (the only one with `contents: write`) adds `SHA256SUMS` and creates the GitHub release with generated notes. Release builds use `lto` and `strip`. Only first-party actions are used (checkout, upload and download artifact).

## Known limits

- No recovery: a lost master password or key file means a lost vault. Keep a copy of the key file apart from the vault.
- While unlocked, the master password sits in the Keychain; any process running as you may be able to read it, and the vault is only as safe as your login. Default window is 24 hours.
- The Keychain entry is keyed by the canonical vault path at `unlock` time. After the vault moves or is renamed, the entry is orphaned: commands prompt again, and `lock` cannot find it because the path no longer resolves. Run `lock` before moving, then `unlock` again. An orphaned entry can be removed with `security delete-generic-password -s ryg -a <old path>`.
- Unsigned dev builds change on every rebuild, so macOS may ask to allow Keychain access again.
- Item passwords print in plain text to the terminal.
- `export` files are not encrypted: anyone who can read the file has every password. Delete them when done. Do not open a CSV export in a spreadsheet: a password that starts with `=`, `+`, `-` or `@` may be run as a formula, and exports do not escape it so that they re-import unchanged.
- A vault with any URL, note or TOTP secret cannot be opened by 0.1.x. URL, note and TOTP secret can only be set by `add` (or `import`); `edit` is a TODO.
- TOTP: the secret lives in the same vault as the password, so one stolen vault opened with the master password yields both factors. That is convenient, not independent two-factor security. The code comes from the system clock; HOTP, Steam Guard and other variants are not supported. The HMAC state inside the `hmac` crate is not wiped, and a typed note cannot contain an empty line.
- `--copy` blocks for 30 seconds. Ctrl-C, SIGTERM and SIGHUP end the wait early and still clear (same unchanged-content rule). SIGKILL or a power cut leaves the value on the clipboard.
- Clipboard-history apps may still keep the copied value.
- Zeroing is partial. Not wiped: `rpassword`'s own read buffer, serde_json's scratch buffer for strings with escapes while parsing, the stdout buffer and terminal scrollback, values passed to the pasteboard or Keychain (and the Security framework's own copies), and the Keychain buffer when its value is not valid UTF-8. Saving and `generate` allocate once, so they leave no abandoned copies. Best-effort `mlock` (errors ignored, e.g. `RLIMIT_MEMLOCK`) keeps the derived key, master password, decrypted JSON, key file bytes and the parsed item passwords and notes out of swap (an item password is locked when it is read from the vault, via the `Secret` type, and its buffer stays in place when moved). Not locked: Argon2's own 64 MiB working memory and the copies listed above, so those can still reach swap. Locked pages are whole pages and stay locked until exit.
- Vaults from the first version (no header) cannot be opened. Use the first commit to read them, then re-add the items.
- The lock file `<file>.lock` stays next to the vault (empty). By default all of them (`.bak`, `.bak.1`, `.bak.2`, `.tmp`, `.lock`) are in `~/.ryg/`.
- Backups cover three saves. A bug that saves a bad vault three times in a row loses the good one. Backups are copies on the same disk, not a substitute for a copy elsewhere.
- Process hardening does not stop root. `PT_DENY_ATTACH` also blocks your own debugger.
- Unaudited. Not for real passwords.

## TODO

Not done yet, in rough priority order:

1. Independent crypto review and a written threat model.
2. Touch ID gate on Keychain reads, and sign and notarize the macOS release binary (ends the Gatekeeper warning and the "allow access?" prompts).
3. Features: `edit` (a URL, note or TOTP secret can only be set when an item is added), search.
4. CLI tests inside the repo (terminal scenarios currently live outside it) and Windows in CI.
5. Windows support (clipboard, secret storage).
6. `SECURITY.md` with a disclosure contact, a changelog, and an Intel macOS target.