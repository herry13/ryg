# ryg: MVP spec

## Goal

Local CLI that stores username/password pairs in one encrypted file, unlocked by a master password.

## Scope

In: `add`, `get`, `list`, `delete`, `generate`, one vault file, one master password.
Out: Secret Key, TOTP, auto-lock, memory zeroing, file permissions, sync, GUI, multi-vault, edit command.

## CLI

`ryg [--file <path>] <command>` (`--file` default `vault.bin`)

| Command | Behaviour |
|---|---|
| `add <name> <user> [-g[=LEN]] [-y]` | Prompts master password, then item password twice (must match, else `passwords differ`). With `-g`/`--generate` it skips the item prompts and stores a random password (same generator and charset as `generate`, LEN 8 to 128, default 20; the value must be attached with `=`). The password is not printed; read it with `get`. Creates the vault if the file is missing. If the name already exists it asks `overwrite? [y/N]` first (before the item prompts); anything but `y` aborts with `not overwritten` and the vault is untouched. `-y`/`--yes` skips the question and overwrites. |
| `get <name> [--user\|--password] [-c]` | Prompts master password. Prints `user` then `password`, one per line, with a trailing newline. With `--user` or `--password` prints only that value with no trailing newline, for piping. The two flags conflict. `-c`/`--copy` puts the password (or the username with `--user`) on the system clipboard and prints nothing. It then waits 30 seconds (notice on stderr) (or until Ctrl-C) and clears the clipboard, unless its content changed meanwhile. Prompts go to the terminal, not stdout. Error `not found` if absent. |
| `generate [length]` | No master password, no file access. Prints a random password. Length 8 to 128, default 20. Charset: A-Z a-z 0-9 and `!@#$%^&*-_=+`. OS RNG with rejection sampling (no modulo bias). |
| `delete <name> [-y]` | Prompts master password. Error `not found` if absent. Otherwise asks `delete 'name'? [y/N]`; anything but `y` aborts with `not deleted` and the vault is untouched. `-y`/`--yes` skips the question. Then removes the item and saves. |
| `login [--hours N]` | macOS only. Prompts master password, checks it against the vault, then stores it in the login Keychain (service `ryg`, account = canonical vault path) with an expiry. N is 1 to 720, default 24. Fails with `wrong password or corrupt vault` (nothing stored) or `no vault yet, run add first`. |
| `logout` | Deletes the stored Keychain entry for this vault file. No error if none. |
| `list` | Prompts master password. Prints item names, sorted. |

Every command except `generate`, `login` and `logout` first tries the Keychain entry: if it exists, is unexpired and decrypts the vault, the master password prompt is skipped. An expired entry is deleted. An entry that no longer decrypts (master password changed, vault corrupt) is deleted and the normal prompt is used. On other platforms there is no Keychain and the prompt always appears.

On creation, `add` asks for the master password twice. `get` and `list` on a missing file fail with `no vault yet, run add first`.
Errors print to stderr and exit non-zero.

## Data model

Plaintext: JSON object `name -> [user, password]` (`BTreeMap<String, (String, String)>`).

## File format

`salt(16) | nonce(24) | ciphertext`, ciphertext includes the 16-byte Poly1305 tag.
Files shorter than 40 bytes are rejected as corrupt.

## Crypto

- KDF: Argon2id, crate defaults (`argon2` 0.5: 19 MiB, 2 passes, 1 lane), 32-byte key.
- Cipher: XChaCha20-Poly1305 (`chacha20poly1305` 0.10).
- Salt and nonce: fresh from the OS RNG on every save.
- Wrong password and tampered file both fail authentication with `wrong password or corrupt vault`.

## Durability

Save writes `<file>.tmp`, then renames over `<file>`.

## Acceptance

- `seal` then `open` with the same password returns the same vault.
- `open` with a wrong password fails.
- `open` on a truncated file fails.
- `generate` returns the requested length using only charset characters.
- Keychain: an unexpired entry is used, an expired one is ignored and deleted, a stale one falls back to the prompt and is deleted (macOS unit test).
- Covered by `cargo test`. CLI prompts are not covered (need a TTY).

## Known limits

- Master password cannot be changed or recovered.
- While logged in, the master password sits in the Keychain; any process running as you may be able to read it, and the vault is only as safe as your login. Default window is 24 hours.
- Unsigned dev builds change on every rebuild, so macOS may ask to allow Keychain access again.
- No Touch ID gate on Keychain reads.
- Item passwords print in plain text to the terminal.
- `--copy` blocks for 30 seconds. Ctrl-C, SIGTERM and SIGHUP end the wait early and still clear (same unchanged-content rule). SIGKILL or a power cut leaves the value on the clipboard.
- Clipboard-history apps may still keep the copied value.
- Secrets are not zeroed in memory.
- Vault file is created with the default umask.
- A stale `<file>.tmp` is overwritten on the next save.
- Unaudited. Not for real passwords.
