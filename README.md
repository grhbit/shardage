# slip39

Personal offline backup for one master passphrase. Keep the database and
its independent key file backed up separately. Neither is included here.

## Build

```sh
cargo build --release --locked
cargo test --release --locked
cargo clippy --locked --all-targets -- -D warnings
```

On macOS and Linux, run `python3 tests/terminal.py` after the release build
to exercise the interactive CLI with synthetic data (Python 3.11+).

## Back up and recover

Use a private interactive terminal. Disable terminal logging, recording and
scrollback before starting. Use a terminal that supports the alternate screen.
The sheet requires at least 54 columns and 19 rows.
Input echo stays off throughout the command, including screen transitions.
Wait for the prompt before typing. On Unix, SIGTERM, SIGINT and SIGHUP
request cancellation at the next input or cancellation check. The program
restores terminal settings on normal exit and cooperative cancellation.
This cannot prevent recording or guarantee cleanup after a forced termination. Anyone
who obtains the encrypted file and a quorum of shares can recover the text.
Use a disposable sample before entrusting real data to this unaudited tool.

```sh
target/release/slip39 seal master.age
target/release/slip39 verify master.age
target/release/slip39 open master.age
```

By default, seal checks four randomly selected positions per sheet.
For full transcription checks, use `target/release/slip39 seal --strict master.age`.
The default is 2 of 3. To issue five sheets and require any three, run
`target/release/slip39 seal master.age 3/5` instead. Use 2 ≤ K ≤ N ≤ 16.
Only seal takes a ratio. Label each sheet with the filename, version and K/N.
Each share encodes K but does not record N.

1. **seal** asks twice for the same nonblank UTF-8 line (up to 4096 bytes,
   no control characters). Spaces are significant. Tabs cancel the operation.
   Use a terminal with bracketed paste support if pasting. Otherwise a newline
   can act like Enter. Pasted text containing U+FFFD is rejected because the
   terminal library also uses it to replace invalid UTF-8. Type an intentional
   U+FFFD directly. Esc or Ctrl+C cancels hidden input. Copy each 33-word share
   onto a separate sheet, reading down the numbered columns. Press Enter to
   hide the sheet or Esc to cancel. Read the requested word numbers from paper.
   Press F2 during either check to show the current sheet again. Enter hides
   it and resumes at the same word, including any partial input. Esc cancels
   the entire seal operation. Completed sheets cannot be revisited.
   A spot check can miss mistakes in the other 29 words. Strict mode checks
   all 33 in order. Internally, the program tests the generated shares in
   rotating sets of K and checks decryption before displaying any sheets.
   Use a private directory. The program stages only ciphertext there and
   checks it again after transcription. It publishes the final file without
   overwriting existing files. A forced exit can leave an encrypted temporary
   file. If sealing fails, discard the new set and retry with a fresh filename.
2. **verify** asks for K different shares and the original master passphrase.
   Enter all 33 words for each share, including the first three.
   A blank or incorrect passphrase prompts you again without repeating the shares. Esc cancels.
   It checks the saved file without displaying its contents. Verify from paper before relying on the backup.
   Repeat with different combinations to cover every sheet. Store the sheets in separate locations.
   Label them with the matching backup version. A new seal creates a fresh
   key and a new set of sheets every time.
3. **open** asks for K different shares and displays the recovered
   passphrase between two `|` markers. The markers are outside the text.
   F3 toggles a UTF-8 hex view for invisible characters. Use the left and
   right arrows to move between pages. Enter or Esc hides the result.
   Both views reveal the secret. No plaintext file is written. Close the
   private terminal afterwards and check that no history or recordings remain.

### Entering shares

Type until one word matches, then press Space, Enter or Tab. For example,
`ac` is ambiguous, while `aca` selects `academic`. Full words also work. The current
prefix and suggestions are visible. Backspace only deletes letters in the current word.
With an empty word, press Left to re-enter the previous word. Esc cancels. Master passphrase input stays hidden.

For both `open` and `verify`, enter all 33 words of each share starting at word 1.
The first four words give a provisional threshold. A duplicate is rejected at word 4.
If a checksum fails, retry only that sheet. Use sheets from the same set.
If the first sheet was from another set, cancel and start again.

The CLI uses terminal input and stderr for prompts and display. It rejects
redirected stdin or stderr. No secrets are required in command arguments.
Memory wiping is best effort. Terminal history, swap, dumps, library buffers
and transient copies cannot be guaranteed clean.

## Recovery without this program

Keep these instructions with the ciphertext. The formats are standard.

1. Use a trusted offline [SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)
   implementation supporting extendable backups. Combine exactly K shares with
   **an empty SLIP-39 passphrase**. There is one group (default 2 of 3 members),
   iteration exponent 1. The result is a 32-byte random secret.
2. Convert all 32 bytes to exactly **64 lowercase hexadecimal characters**,
   retaining leading zeros, without spaces, prefix or newline.
3. Run `age -d master.age` or `rage -d master.age`. Enter that hex string at
   the passphrase prompt. The binary age file uses scrypt (log N = 16).
   The decrypted UTF-8 bytes are the original master passphrase, with no
   added newline. Never paste the recovery key into a shell command or website.

## Library

The underlying Rust library still provides grouped split and combine, including
legacy recovery. It accepts even lengths from 16 to 64 bytes. Use at least
128 bits of entropy. The library defaults to a recovery exponent limit of 5.
An incorrect SLIP-39 passphrase alone is not detected.

The [word list](https://github.com/trezor/python-shamir-mnemonic/blob/master/shamir_mnemonic/wordlist.txt)
and [test vectors](https://github.com/trezor/python-shamir-mnemonic/blob/master/vectors.json)
come from Trezor's python-shamir-mnemonic. See [LICENSE-SatoshiLabs](LICENSE-SatoshiLabs).
