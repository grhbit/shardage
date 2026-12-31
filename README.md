# shardage

Shardage backs up a master passphrase for offline recovery using
[age](https://github.com/FiloSottile/age) and SLIP-39. By default, anyone
with **`master.age` and any two of the three sheets** can recover the passphrase.

| Select a sheet | Copy the words onto paper |
| :---: | :---: |
| ![Seal menu with sheet 1 checked and sheet 2 selected](docs/seal.png) | ![Sheet 2 of 3 with 33 demo words in numbered columns](docs/paper.png) |

Store the sheets in separate locations. Back up your database and any
independent key file separately. Shardage backs up only the passphrase.

## Disclaimer

This tool was developed for personal use and has not been
independently audited. Use at your own risk.

Always verify your backups before relying on them.

## How it works

### Backup

`seal` generates a random 256-bit secret. Its 64 lowercase hexadecimal
digits serve as the age passphrase. Each sheet holds one 33-word share
of the same secret.

```mermaid
flowchart TD
    secret["Random 256-bit secret"] --> split["SLIP-39 split (2 of 3)"]
    split --> a["Sheet 1"]
    split --> b["Sheet 2"]
    split --> c["Sheet 3"]
    secret -->|Hex encoding| encrypt["age encryption"]
    master["Master passphrase"] --> encrypt
    encrypt --> file["master.age"]

    classDef keyMaterial fill:#91D5FF,stroke:#398AC0,color:#10243A
    classDef passphrase fill:#FFDD85,stroke:#C29430,color:#10243A
    classDef sheet fill:#DCC2FF,stroke:#9770C7,color:#10243A
    classDef ageOp fill:#FFB47A,stroke:#C66D33,color:#10243A
    classDef ciphertext fill:#98E5C4,stroke:#39986E,color:#10243A
    classDef splitOp fill:#A1E5EA,stroke:#4099A3,color:#10243A
    class split splitOp
    class secret keyMaterial
    class master passphrase
    class a,b,c sheet
    class encrypt ageOp
    class file ciphertext
```

### Recovery

**Combining shares recovers only the 256-bit secret.** `open` uses it to
decrypt the matching file and reveal the master passphrase.

```mermaid
flowchart TD
    shares["Any 2 of 3 sheets"] -->|SLIP-39 combine| secret["256-bit secret"]
    secret -->|Hex encoding| decrypt["age decryption"]
    file["master.age"] --> decrypt
    decrypt --> master["Master passphrase"]

    classDef keyMaterial fill:#91D5FF,stroke:#398AC0,color:#10243A
    classDef passphrase fill:#FFDD85,stroke:#C29430,color:#10243A
    classDef sheet fill:#DCC2FF,stroke:#9770C7,color:#10243A
    classDef ageOp fill:#FFB47A,stroke:#C66D33,color:#10243A
    classDef ciphertext fill:#98E5C4,stroke:#39986E,color:#10243A
    class secret keyMaterial
    class master passphrase
    class shares sheet
    class decrypt ageOp
    class file ciphertext
```

## Build

Build from the repository root with Rust 1.89 or later.

```sh
cargo build --release --locked
```

The examples below use the release binary in `target/release/`. All five
commands work on Unix and Windows. Both support paper sheets and reading
shares from files. Only Unix supports exporting sheets with **F4**.

## Before you start

Practice with a disposable passphrase first.

- Use a private interactive terminal with alternate screen support and at
  least 54 columns and 19 rows. Disable logging, recording and scrollback.
- Wait for each prompt before typing. Shardage disables input echo, but it
  displays word suggestions, sheets and recovered text on screen.
- Use a private directory for the encrypted file. Choose a new filename for
  each backup. Shardage never overwrites an existing file.

## Back up and recover

| Command | When to use it | What you need |
| --- | --- | --- |
| [`seal`](#1-create-a-backup) | Create a new backup | Master passphrase |
| [`verify`](#2-verify-the-backup) | Test a backup without displaying the passphrase | Encrypted file, enough shares and original passphrase |
| [`open`](#3-recover-the-passphrase) | Display the recovered passphrase | Encrypted file and enough shares |
| [`reseal`](#reuse-existing-sheets) | Retry a failed save with existing sheets | Known passphrase and enough shares |
| [`derive`](#restore-a-damaged-sheet) | Restore a damaged or unreadable sheet | K other shares from the same set |

### Printable recovery sheets

Print the blank PDF on A4 paper and cut along the dashed lines before
copying any words. Use one card per share and store the cards separately.

| Template | Cards per page | What to write |
| --- | ---: | --- |
| [Full words](docs/sheet.pdf) | 2 | Each complete word, one letter per box |
| [Compact](docs/sheet-compact.pdf) | 4 | The first four letters of each word |

Four letters uniquely identify each word in the SLIP-39 word list. Treat
compact cards as carefully as full-word cards. Shardage accepts prefixes
during interactive entry. [Share files](#load-shares-from-files) require full words.

### 1. Create a backup

```sh
target/release/shardage seal master.age
```

The default is `2/3`. In `K/N`, **K** is the number of shares required for
recovery and **N** is the number of sheets issued (2 ≤ K ≤ N ≤ 16).
To require three of five sheets, use `target/release/shardage seal master.age 3/5`
instead. Each run creates a fresh key and a new set of sheets.

1. Enter the same master passphrase twice. Input stays hidden. Use one
   nonblank UTF-8 line of up to 4096 bytes without control characters.
   Spaces count. Tab, Esc or Ctrl+C cancels input.
2. In the [sheet menu](#sheet-menu), press **Enter** to show a sheet.
   Copy all 33 entries down the columns (1–11, 12–22, 23–33).
   Give every card in the set the same **Label** to identify the backup
   (for example, its filename and version). Record the **Sheet No.** and **Threshold**
   (K, the number of shares needed for recovery). For a 2/3 backup, write
   `2` under **Threshold**.
3. Hide the sheet, press **F2**, then **A** to check all 33 words against
   your copy. Fill in **Date verified** after the full check passes.
   Repeat for every sheet. On Unix you can also
   [save a sheet to a file](#save-a-sheet-to-a-file-unix-only).
4. Press **F3** to finish and save the encrypted file.

**If saving fails after you copy the sheets, keep them.** Use
[`reseal`](#reuse-existing-sheets) to retry with those sheets. Running
`seal` again would generate a different set.

If you paste a passphrase, use a terminal with bracketed paste support.
Otherwise a newline can submit the input. Shardage rejects pasted U+FFFD
because the terminal library also uses it to replace invalid UTF-8.
Type an intentional U+FFFD directly.

### 2. Verify the backup

```sh
target/release/shardage verify master.age
```

[Enter K different shares](#enter-shares) from your copies, then enter the
original master passphrase. Shardage checks the encrypted file without
displaying its contents. If the passphrase is blank or incorrect, you can
try again without re-entering the shares. Esc cancels.

**Verify every sheet before relying on the backup.** Repeat with different
combinations. For a 2-of-3 backup, try sheets 1 and 2, then sheets 1 and 3.

### 3. Recover the passphrase

```sh
target/release/shardage open master.age
```

Enter K different shares. Shardage displays the passphrase between two
`|` markers. The markers are outside the passphrase.

- Press **F3** to switch between text and UTF-8 hex to inspect invisible characters.
- Use **Left** and **Right** to change pages.
- Press **Enter** or **Esc** to hide the result and close the command.

Both views reveal the secret. Shardage writes no plaintext file during
`open`. Close the private terminal afterwards and check for any history
or recordings.

## Enter shares

For `verify`, `open`, `reseal` and `derive`, use shares from the same set.
Start at word 1 and enter all 33 words of each share.

- Type until only one word matches, then press **Space**, **Enter** or **Tab**.
  For example, `ac` is ambiguous, while `aca` selects `academic`. Full words
  also work. The current prefix and suggestions are visible.
- **Backspace** deletes letters in the current word. With an empty word,
  press **Left** to edit the previous word. **Esc** cancels.
- The first four words give a provisional threshold. Shardage rejects
  duplicates at word 4. If a checksum fails, retry only that sheet.
  If you started with a sheet from the wrong set, cancel and start again.

### Load shares from files

Use `-s PATH` or `--share PATH` once per file on Unix or Windows.
Each regular UTF-8 file must contain one share of 33 full words separated
by whitespace (8 KiB maximum, including an optional leading UTF-8 BOM).
Use only file paths in arguments. Paths may
appear in shell history or process listings. Never pass the words themselves.

```sh
target/release/shardage open master.age -s usb/share.txt
target/release/shardage verify master.age --share first.txt -s second.txt
target/release/shardage derive -s first.txt
```

The CLI validates files in order and prompts for any remaining shares.
Invalid, duplicate or excess files stop the command. A private terminal
is still required. Keep different shares on separate media.

## Sheet menu

During `seal` or `derive`, use **Up** and **Down** or type a sheet number
to select a sheet. You can revisit sheets in any order.

| Key | Action |
| --- | --- |
| **Enter** | Show the selected sheet. Press Enter or Esc to hide it. |
| **F2** | After viewing a sheet, choose **4** for four random words or **A** for all 33. |
| **F3** | Finish. For `seal`, show or save every sheet first. |
| **F4** | Save the selected sheet as plaintext without displaying it (Unix only). |
| **Esc** | At the menu, request cancellation. Only **Y** confirms. |
| **Ctrl+C** | Abort immediately. |

During a check, press **F2** to see the sheet again. Hide it to resume at
the same word. **Esc** during word entry abandons only that check.
**Checked** shows the largest completed check for each sheet. A spot check
can miss errors in the other 29 words. Repeated spot checks do not add up.

If any sheet is unchecked, `seal` shows the count when you finish. Press
**Y** to save anyway or **Enter** to return to the menu. Checks are optional
for `derive`.

### Save a sheet to a file (Unix only)

**F4 exports a plaintext share.** Use separate private media for different
shares. Cancelling `seal` discards the staged ciphertext but leaves exported
sheets on disk. Keep trusted sheets if you plan to use `reseal`. Otherwise
discard them.

1. Press **F4** and enter a literal path including the directory. Shell
   expansion is unavailable. Input is limited to 4096 UTF-8 bytes. Control
   characters, bidirectional controls and selected invisible characters are
   rejected. After invalid or oversized input, press **Ctrl+U** to clear the
   path and resume editing. **Esc** returns to the menu.
2. Press **Enter** to review the absolute path with parent symlinks resolved.
   The bars around the path make trailing spaces visible.
   Press **Y** to write or **N** to edit. If the directory identity changes,
   review the destination again.

Shardage keeps the reviewed directory open and creates the file using that
handle and a single filename. It requests mode `0600`, which some removable
filesystems may ignore. A failed write can leave a partial file.

Each file contains 33 lowercase words separated by spaces and ends with
one LF. **Saved** means the write and sync succeeded. The word check is separate.

## Reuse existing sheets

Suppose you copy all the sheets onto paper, press **F3**, and the final
save to a USB drive fails. You have the sheets but no `master.age`.
With `reseal`, you can finish the backup without copying a new set.

**You still need to know the master passphrase.** The sheets recover the
256-bit secret. Shardage uses it to encrypt whatever passphrase you enter
and cannot check it against the original.

Choose an unused path in a private local directory on a working drive.
For example, from the repository root on a private local drive, run

```sh
target/release/shardage reseal master.age
target/release/shardage verify master.age
```

1. For `reseal`, enter K trusted shares (or supply them with `-s`), then
   type the master passphrase twice.
2. Run `verify` with different combinations to check every sheet.
3. After copying the file to your backup medium, run `verify` on that copy.

You can also use `reseal` after losing the file or changing your passphrase.
Any K shares from the set can still open each earlier file and reveal the
passphrase it contains. If a sheet is lost or may have been exposed,
use `seal` to create a fresh secret and new sheets.

## Restore a damaged sheet

Use `derive` when a sheet is still in your possession but damage has made
some words unreadable. With K other shares from the same set, you can
reproduce the **original 33 words in order** without `master.age` or the
master passphrase.

**If a sheet is lost, use [`seal`](#1-create-a-backup) to create a fresh
backup with new shares.** Someone else may have the lost sheet. Neither
`derive` nor `reseal` invalidates it. The old shares still work with the
old encrypted file.

For example, if water damage makes sheet 3 of a 2-of-3 backup unreadable,
run

```sh
target/release/shardage derive
```

1. Enter sheets 1 and 2. Shardage reads K from the first sheet and
   stops after exactly K distinct shares.
2. Select **3** in the [sheet menu](#sheet-menu) and press **Enter**.
   Copy the words, hide the sheet, then press **F2** and **A** to check
   all 33 words. You can restore other damaged sheets in the same session.
3. Press **F3** to finish. To test the restored sheet, run `verify` with
   the encrypted file, the restored sheet and K−1 other sheets.

**Check the original sheet number.** SLIP-39 does not record N. The menu
marks numbers above the highest input with `?`, even if you originally
issued that sheet. In this example, sheet 3 is marked `?`.

### Issue an additional sheet

Selecting a previously unused number from 1 to 16 creates another valid
share with the same threshold. Restoring or adding a sheet leaves all
existing shares valid. If a sheet may have leaked, use `seal` to create
a fresh backup.

## File and terminal safeguards

Before asking for secrets, `seal` and `reseal` check whether the filesystem
supports saving a new file without overwriting an existing one. If the
check fails, use a private local directory and verify the copy on the
destination medium afterwards.
The test cannot prevent later failures such as device removal.

Before displaying sheets, `seal` tests rotating sets of K shares and checks
decryption. It stages only ciphertext in the destination directory and
checks it again after transcription. A forced exit can leave an encrypted
temporary file. If saving fails, see [`reseal`](#reuse-existing-sheets).

Input echo stays off even during screen transitions. On Unix, SIGTERM,
SIGINT and SIGHUP request cancellation at the next input or cancellation
check. Shardage restores terminal settings on normal exit and cooperative
cancellation. It cannot prevent recording or guarantee cleanup after a
forced termination.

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
   iteration exponent 1. The result is the 256-bit (32-byte) random secret.
2. Convert all 32 bytes to exactly **64 lowercase hexadecimal characters**,
   retaining leading zeros, without spaces, prefix or newline.
3. Run `age -d master.age` or `rage -d master.age`. Enter that hex string at
   the passphrase prompt. The binary age file uses scrypt (log N = 16).
   The decrypted UTF-8 bytes are the original master passphrase, with no
   added newline. Never paste the recovery key into a shell command or website.

## Development

The CLI and Rust library are both named `shardage`.

```sh
cargo test --release --locked
cargo clippy --locked --all-targets -- -D warnings
```

On macOS and Linux, run `python3 tests/terminal.py` after the release build
to exercise the interactive CLI with synthetic data (Python 3.11+).

Run `mise run sheet` to regenerate both printable PDFs from
[the Typst template](docs/sheet.typ).

### Rust library

The library supports grouped split and combine, including
legacy recovery. It accepts even lengths from 16 to 64 bytes. Use at least
128 bits of entropy. The library defaults to a recovery exponent limit of 5.
An incorrect SLIP-39 passphrase alone is not detected.

## License

Shardage is licensed under the [MIT License](LICENSE).

The [word list](https://github.com/trezor/python-shamir-mnemonic/blob/master/shamir_mnemonic/wordlist.txt)
and [test vectors](https://github.com/trezor/python-shamir-mnemonic/blob/master/vectors.json)
come from Trezor's python-shamir-mnemonic. See [LICENSE-SatoshiLabs](LICENSE-SatoshiLabs).
