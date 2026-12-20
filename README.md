# shardage

Offline passphrase recovery with age and SLIP-39. Keep the database and
its independent key file backed up separately. Neither is included here.

The CLI is named `shardage`. The internal Rust library remains `slip39`.

## Build

Minimum supported Rust version (MSRV): 1.89.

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
target/release/shardage seal master.age
target/release/shardage verify master.age
target/release/shardage open master.age
```

### Sheet menu

Windows supports `seal`, `reseal`, `open`, `verify` and `derive` with paper sheets.
Plaintext sheet export (F4) is available only on Unix.

After entering the passphrase for `seal` or the required shares for `derive`,
select a sheet with Up/Down or type its number. You can revisit sheets in any order.

- **Enter** shows the sheet. Enter or Esc hides it and returns to the menu.
- **F2** after viewing a sheet offers **4** for four random words or **A** for all 33.
  During a check, F2 shows the sheet again. Hide it to resume at the same word.
  Esc from word entry abandons only that check. Checked shows the largest
  completed check for each sheet. Repeated spot checks do not add up.
- **F4** (Unix only) saves the selected sheet without showing its words. Enter a literal
  filename including the directory (no shell expansion), then press Enter to review
  the absolute path with parent symlinks resolved. Press Y to write or N
  to edit. Ctrl+U clears the path. Esc returns to the menu.
  The reviewed directory stays open until confirmation.
  Creation uses that handle and a single filename. If the directory identity
  changes, review the destination again.
  Each file is **plaintext** with 33 lowercase words separated by spaces
  and one final LF. Existing files are never overwritten. Use separate private
  media for different sheets. Unix creation requests mode 0600, but removable
  filesystems may not enforce Unix permissions. A failed write can leave a
  partial file. Saved indicates a successful write and sync, not a word check.
- **F3** finishes. For `seal`, first show every sheet or save it on Unix.
  If any sheet has no completed check, `seal` shows the count
  and asks before saving. Press Y to save anyway or Enter to return to the menu.
  Deriving requires no checks.
- **Esc** at the menu asks before cancelling. Only Y confirms. Cancelling
  a seal discards the staged ciphertext. **Exported sheets remain on disk.**
  Keep trusted sheets if you intend to use `reseal`. Otherwise discard them.
  Ctrl+C remains an immediate abort.

The default is 2 of 3. To issue five sheets and require any three, run
`target/release/shardage seal master.age 3/5` instead. Use 2 ≤ K ≤ N ≤ 16.
Label each sheet with the filename, version and K/N.
Each share encodes K but does not record N.

1. **seal** asks twice for the same nonblank UTF-8 line (up to 4096 bytes,
   no control characters). Spaces are significant. Tabs cancel the operation.
   Use a terminal with bracketed paste support if pasting. Otherwise a newline
   can act like Enter. Pasted text containing U+FFFD is rejected because the
   terminal library also uses it to replace invalid UTF-8. Type an intentional
   U+FFFD directly. Esc or Ctrl+C cancels hidden input. On Unix you can save each share with F4. Otherwise copy
   it onto a separate sheet, reading down the numbered columns.
   A spot check can miss mistakes in the other 29 words. Choose A for a
   full check. Internally, the program tests the generated shares in
   rotating sets of K and checks decryption before displaying any sheets.
   Use a private directory. The program stages only ciphertext there and
   checks it again after transcription. It publishes the final file without
   overwriting existing files. A forced exit can leave an encrypted temporary
   file. If publication fails, see `reseal` below.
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

### Replace a missing ciphertext with existing sheets

If you still know the passphrase and have K trusted sheets, run:

```sh
target/release/shardage reseal replacement.age
target/release/shardage verify replacement.age
```

Enter K shares (or supply them with `-s`), then type the passphrase twice.
This creates a new ciphertext with the same sheet key. It cannot tell whether
the text matches the lost original. Check it against the database first.
Any quorum from the old set still works. If you suspect exposure, use a fresh
`seal` instead. Verify with different combinations to cover every sheet.

Both commands that create backups test no-overwrite publication before
asking for secrets. If the filesystem rejects it, use a private local
directory and verify the copy on the destination medium afterwards.
The test cannot prevent later failures such as device removal.

### Reconstruct or issue a sheet

Run `target/release/shardage derive` and enter K intact sheets from one group.
The first sheet supplies K. Choose any available number (1–16). Copy
and optionally check as many sheets as needed in the same session. No file or passphrase is needed.
Use `verify` with the saved file and K−1 other sheets afterwards.

SLIP-39 does not record N. Check your labels. A number above the highest
input is marked `?`. Any previously unissued number creates another valid
sheet with the same threshold. For example, sheets 1 and 15 can recover
a 2-of-3 backup after issuing sheet 15. This does not revoke any sheet.
If a sheet may have leaked, create a fresh backup instead.

### Load shares from files

Use `-s PATH` or `--share PATH` once per file on Unix or Windows.
Each regular UTF-8 file must contain one share of 33 full words separated
by whitespace (8 KiB maximum, including an optional leading UTF-8 BOM).
Use only file paths in arguments. Paths may
appear in shell history or process listings. Never pass the words themselves.

```sh
shardage open master.age -s usb/share.txt
shardage verify master.age --share first.txt -s second.txt
shardage derive -s first.txt
```

The CLI validates files in order and prompts for any remaining shares.
Invalid, duplicate or excess files stop the command. A private terminal
is still required. Keep different shares on separate media.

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
At startup the Unix CLI tries to set both core file size limits to zero.
On Linux it also disables process dumpability if permitted. These measures
are independent and failures do not prevent recovery.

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

## License

Shardage is licensed under the [MIT License](LICENSE).

The [word list](https://github.com/trezor/python-shamir-mnemonic/blob/master/shamir_mnemonic/wordlist.txt)
and [test vectors](https://github.com/trezor/python-shamir-mnemonic/blob/master/vectors.json)
come from Trezor's python-shamir-mnemonic. See [LICENSE-SatoshiLabs](LICENSE-SatoshiLabs).
