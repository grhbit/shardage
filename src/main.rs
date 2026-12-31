#[cfg(unix)]
mod export;
#[cfg(unix)]
use export::{Destination, save_sheet, sheet_destination};
mod entry;
mod screen;
use age::{scrypt, secrecy::SecretString};
use shardage::{Bytes, Mnemonic};
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const HELP: &str = "shardage seal FILE [K/N]  Back up one passphrase (default 2/3)
  Choose a 4-word or 33-word check per sheet with F2.
shardage reseal FILE [-s PATH]...   Encrypt a known passphrase with existing sheets
shardage verify FILE [-s PATH]...   Test shares against the original passphrase without revealing it
shardage derive [-s PATH]...        Reconstruct or issue a sheet (1-16)
shardage open FILE [-s PATH]...     Reveal the recovered passphrase on this terminal

  -V, --version      Print the shardage version and exit.
  -s, --share PATH   Read one 33-word share per file; enter remaining shares manually.

Use a private terminal. Disable recording and terminal logging.
Type until one word matches, then press Space. Recovery detects the threshold. No files are overwritten.";
const MAX_TEXT: usize = 4096;
const MAX_FILE: usize = 8192;
const WORK_FACTOR: u8 = 16;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Default, Clone, Copy)]
struct Status {
    viewed: bool,
    saved: bool,
    checked: usize,
    provided: bool,
}

enum Choice {
    Show(usize),
    #[cfg(unix)]
    Export(usize),
    Check(usize, bool),
    Finish,
}

trait Console {
    fn menu(&mut self, status: &[Status], threshold: usize, selected: usize) -> Result<Choice>;
    fn ask(&mut self, prompt: &str) -> Result<Mnemonic>;
    fn show(&mut self, text: &str) -> Result<()>;
    fn retry(&mut self, reason: &str) -> Result<()> {
        self.show(reason)
    }
    fn sheet(&mut self, share: &str, index: usize, count: Option<u8>) -> Result<()>;
    fn reveal(&mut self, text: &str) -> Result<()>;
    fn share(&mut self, set: &entry::Set, expected: Option<&SheetCheck>) -> Result<Mnemonic>;
}

#[derive(Default)]
struct Terminal {
    retry: Option<String>,
}
impl Console for Terminal {
    fn menu(&mut self, status: &[Status], threshold: usize, selected: usize) -> Result<Choice> {
        screen::menu(status, threshold, selected)
    }
    fn retry(&mut self, reason: &str) -> Result<()> {
        self.retry = Some(reason.to_owned());
        Ok(())
    }
    fn sheet(&mut self, share: &str, index: usize, count: Option<u8>) -> Result<()> {
        screen::sheet(share, index, count)
    }
    fn reveal(&mut self, text: &str) -> Result<()> {
        screen::reveal(text)
    }
    fn share(&mut self, set: &entry::Set, expected: Option<&SheetCheck>) -> Result<Mnemonic> {
        screen::input(set, expected, self.retry.take().as_deref())
    }
    fn ask(&mut self, prompt: &str) -> Result<Mnemonic> {
        screen::password(prompt)
    }
    fn show(&mut self, text: &str) -> Result<()> {
        write!(io::stderr().lock(), "{text}\r\n")?;
        Ok(())
    }
}

fn validate(text: &str) -> Result<()> {
    if text.trim().is_empty() || text.len() > MAX_TEXT || text.chars().any(char::is_control) {
        return Err(
            "expected one nonblank line without control characters, up to 4096 UTF-8 bytes".into(),
        );
    }
    Ok(())
}

fn check(actual: &[u8], expected: &[u8]) -> Result<()> {
    if !bool::from(actual.ct_eq(expected)) {
        return Err("passphrases differ".into());
    }
    Ok(())
}

// Independent recovery: use these 64 lowercase characters as the age password.
fn password(key: &[u8]) -> SecretString {
    SecretString::from(hex::encode(key))
}

fn decrypt(decoder: age::Decryptor<&[u8]>, key: &[u8]) -> Result<Mnemonic> {
    let mut identity = scrypt::Identity::new(password(key));
    identity.set_max_work_factor(WORK_FACTOR);
    let mut stream = decoder.decrypt(std::iter::once(&identity as &dyn age::Identity))?;
    // Read to authenticated EOF before revealing any text.
    let mut bytes = Bytes::new(Vec::with_capacity(MAX_FILE));
    stream.read_to_end(&mut bytes)?;
    let text = std::str::from_utf8(&bytes)?;
    validate(text)?;
    // Validate before transferring ownership out of the wiping buffer.
    Ok(Mnemonic::new(String::from_utf8(std::mem::take(
        &mut *bytes,
    ))?))
}

struct SheetCheck<'a> {
    share: &'a str,
    index: usize,
    count: Option<u8>,
    positions: Vec<usize>,
}

impl<'a> SheetCheck<'a> {
    fn new(share: &'a str, index: usize, count: Option<u8>, strict: bool) -> Result<Self> {
        let mut positions: Vec<_> = (0..33).collect();
        if !strict {
            // Partial Fisher-Yates shuffle with unbiased byte sampling.
            for i in 0..4 {
                let remaining = positions.len() - i;
                loop {
                    let mut byte = [0u8];
                    getrandom::fill(&mut byte).map_err(|_| "OS randomness unavailable")?;
                    let value = usize::from(byte[0]);
                    if value < 256 - 256 % remaining {
                        positions.swap(i, i + value % remaining);
                        break;
                    }
                }
            }
            positions.truncate(4);
            positions.sort_unstable();
        }
        Ok(Self {
            share,
            index,
            count,
            positions,
        })
    }

    fn word(&self, step: usize) -> &str {
        self.share
            .split_whitespace()
            .nth(self.positions[step])
            .expect("generated 33-word share")
    }
}

fn manage<T: AsRef<str>>(
    console: &mut impl Console,
    threshold: usize,
    mut status: Vec<Status>,
    reserved: Option<&Path>,
    sheet: impl Fn(usize) -> Result<T>,
) -> Result<bool> {
    let sealing = reserved.is_some();
    let count = sealing.then_some(status.len() as u8);
    let mut selected = status
        .iter()
        .position(|s| !s.provided)
        .ok_or("all sheets supplied")?;
    loop {
        let action = console.menu(&status, threshold, selected)?;
        selected = match action {
            Choice::Finish => return Ok(status.iter().all(|s| s.checked == 33)),
            #[cfg(unix)]
            Choice::Export(i) => {
                let words = sheet(i)?;
                status[i].saved |= screen::export(i + 1, words.as_ref(), reserved)?;
                selected = i;
                continue;
            }
            Choice::Show(i) | Choice::Check(i, _) => i,
        };
        let state = &mut status[selected];
        let words = sheet(selected)?;
        let index = selected + 1;
        if let Choice::Check(_, full) = action {
            let challenge = SheetCheck::new(words.as_ref(), index, count, full)?;
            let copy = console.share(&entry::Set::default(), Some(&challenge))?;
            if !copy.is_empty()
                && copy.split_whitespace().count() == challenge.positions.len()
                && copy
                    .split_whitespace()
                    .enumerate()
                    .all(|(i, w)| challenge.word(i).eq_ignore_ascii_case(w))
            {
                state.checked = state.checked.max(challenge.positions.len());
            }
        } else {
            console.sheet(words.as_ref(), index, count)?;
            state.viewed = true;
        }
    }
}

fn policy(value: &str) -> Result<(u8, u8)> {
    let (k, n) = value.split_once('/').ok_or("expected K/N")?;
    let (k, n) = (k.parse()?, n.parse()?);
    if !(2..=16).contains(&n) || !(2..=n).contains(&k) {
        return Err("expected 2 <= K <= N <= 16".into());
    }
    Ok((k, n))
}

fn filename(path: &Path) -> Result<&std::ffi::OsStr> {
    let name = path.file_name().ok_or("expected a filename")?;
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        return Err("expected a filename, not a directory".into());
    }
    Ok(name)
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(unix)]
fn sync_directory(directory: &File) -> io::Result<()> {
    match directory.sync_all() {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn prepare_backup(path: &Path) -> Result<tempfile::NamedTempFile> {
    filename(path)?;
    // Reject existing names, including dangling symlinks, before asking for secrets.
    match path.symlink_metadata() {
        Ok(_) => return Err("destination already exists".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let parent = parent_dir(path);
    // Creating a temporary file alone does not test no-clobber publication.
    let probe = tempfile::tempdir_in(parent)?;
    tempfile::NamedTempFile::new_in(probe.path())?
        .persist_noclobber(probe.path().join("test"))
        .map_err(|e| format!("Cannot publish safely here. Try a local directory. {e}"))?;
    probe.close()?;
    Ok(tempfile::NamedTempFile::new_in(parent)?)
}

fn confirmed_text(console: &mut impl Console) -> Result<Mnemonic> {
    let text = console.ask("Master passphrase: ")?;
    validate(&text)?;
    check(
        text.as_bytes(),
        console.ask("Repeat master passphrase: ")?.as_bytes(),
    )?;
    Ok(text)
}

fn encrypt_checked(text: &str, key: &[u8]) -> Result<Vec<u8>> {
    let mut recipient = scrypt::Recipient::new(password(key));
    recipient.set_work_factor(WORK_FACTOR);
    let ciphertext = age::encrypt(&recipient, text.as_bytes())?;
    drop(recipient);
    check(
        decrypt(age::Decryptor::new_buffered(ciphertext.as_slice())?, key)?.as_bytes(),
        text.as_bytes(),
    )?;

    Ok(ciphertext)
}

fn publish(pending: tempfile::NamedTempFile, path: &Path, ciphertext: &[u8]) -> Result<()> {
    // The destination directory can change while the user copies the sheets.
    let mut staged = Vec::new();
    pending
        .reopen()?
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut staged)?;
    if staged != ciphertext {
        return Err("temporary backup changed before publication".into());
    }
    screen::check_cancelled()?;
    pending.persist_noclobber(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .custom_flags(rustix::fs::OFlags::DIRECTORY.bits() as i32)
            .open(parent_dir(path))
            .and_then(|dir| sync_directory(&dir))
            .map_err(|e| format!("Backup created, but directory sync failed: {e}"))?;
    }
    Ok(())
}

fn read_key(
    console: &mut impl Console,
    purpose: entry::Purpose,
    paths: &[PathBuf],
) -> Result<Bytes> {
    let set = read_shares(
        console,
        entry::Set {
            purpose,
            ..Default::default()
        },
        paths,
    )?;
    let lines: Vec<_> = set.lines.iter().map(|s| s.as_str()).collect();
    Ok(shardage::combine(&lines, b"")?)
}

fn reseal(console: &mut impl Console, path: &Path, paths: &[PathBuf]) -> Result<()> {
    let mut pending = prepare_backup(path)?;
    console.show("Reusing the sheet key. The original passphrase cannot be checked.")?;
    let key = read_key(console, entry::Purpose::Reseal, paths)?;
    let text = confirmed_text(console)?;
    let ciphertext = encrypt_checked(&text, &key)?;
    drop(text);
    drop(key);
    pending.write_all(&ciphertext)?;
    pending.as_file().sync_all()?;
    publish(pending, path, &ciphertext)?;
    console.show("Resealed. Run verify with the original passphrase and paper sheets.")
}

fn seal(console: &mut impl Console, path: &Path, (k, n): (u8, u8)) -> Result<()> {
    let mut pending = prepare_backup(path)?;
    let text = confirmed_text(console)?;
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *key).map_err(|_| "OS randomness unavailable")?;
    let ciphertext = encrypt_checked(&text, key.as_slice())?;
    let groups = shardage::split(key.as_slice(), b"", 1, &[(k, n)], 1)?;
    let copies = &groups[0];
    // Test each generated share in a rotating quorum without enumerating C(n,k) combinations.
    for start in 0..if k == n { 1 } else { copies.len() } {
        let quorum: Vec<_> = (0..usize::from(k))
            .map(|i| copies[(start + i) % copies.len()].as_str())
            .collect();
        let recovered = shardage::combine(&quorum, b"")?;
        check(&recovered, key.as_slice())?;
    }
    drop(key);
    drop(text);
    screen::check_cancelled()?;

    // Stage only ciphertext. Surface write or sync failures before transcription.
    pending.write_all(&ciphertext)?;
    pending.as_file().sync_all()?;
    console.show("Keep the sheets separate. If saving fails, keep the sheets for reseal.")?;
    let full = manage(
        console,
        k.into(),
        vec![Status::default(); copies.len()],
        Some(path),
        |i| Ok(copies[i].as_str()),
    )?;
    drop(groups);
    publish(pending, path, &ciphertext)?;
    console.show(if full {
        "Sealed. All 33 words checked per sheet. Run verify on the saved file."
    } else {
        "Sealed. Not all sheets were fully checked. Run verify from paper before relying on this backup."
    })
}

fn open_regular(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Opening a FIFO must not block before the file type check.
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    Ok(file)
}

fn load_share(path: &Path) -> Result<Mnemonic> {
    let file = open_regular(path)?;
    let mut text = Mnemonic::new(String::with_capacity(MAX_FILE + 1));
    file.take(MAX_FILE as u64 + 1).read_to_string(&mut text)?;
    if text.len() > MAX_FILE {
        return Err("share file too large".into());
    }
    if text.starts_with('\u{feff}') {
        text.remove(0);
    }
    Ok(text)
}

fn read_shares(
    console: &mut impl Console,
    mut set: entry::Set,
    paths: &[PathBuf],
) -> Result<entry::Set> {
    for (i, path) in paths.iter().enumerate() {
        screen::check_cancelled()?;
        let line = load_share(path).map_err(|e| format!("Share file {}: {e}", i + 1))?;
        set.accept(line)
            .map_err(|e| format!("Share file {}: {e}", i + 1))?;
        if paths.len() > set.threshold {
            return Err(format!("Too many share files. Supply at most {}.", set.threshold).into());
        }
    }
    if !paths.is_empty() {
        console.show(&format!(
            "Loaded {}/{} required shares.",
            paths.len(),
            set.threshold
        ))?;
        if paths.len() == set.threshold {
            return Ok(set);
        }
    }
    loop {
        console.show("Enter all 33 words, starting at word 1.")?;
        let line = console.share(&set, None)?;
        if line.trim().is_empty() {
            return Err("cancelled".into());
        }
        if let Err(reason) = set.accept(line) {
            console.retry(&format!("{reason}. Retry this share."))?;
            continue;
        }
        let remaining = set.threshold - set.lines.len();
        console.show(&format!(
            "Accepted {}/{} required. {} remaining.",
            set.lines.len(),
            set.threshold,
            remaining
        ))?;
        if remaining == 0 {
            return Ok(set);
        }
    }
}

fn derive(console: &mut impl Console, paths: &[PathBuf]) -> Result<()> {
    let set = read_shares(
        console,
        entry::Set {
            purpose: entry::Purpose::Derive,
            ..Default::default()
        },
        paths,
    )?;
    let lines: Vec<_> = set.lines.iter().map(|s| s.as_str()).collect();
    let mut status = vec![Status::default(); 16];
    for line in &lines {
        status[usize::from(shardage::sheet_number(line)? - 1)].provided = true;
    }
    manage(console, set.threshold, status, None, |i| {
        Ok(shardage::derive(&lines, (i + 1) as u8)?)
    })?;
    Ok(())
}

fn recover(console: &mut impl Console, path: &Path, verify: bool, paths: &[PathBuf]) -> Result<()> {
    // A swapped file argument can put a plaintext share in this buffer.
    let mut ciphertext = Bytes::new(Vec::with_capacity(MAX_FILE + 1));
    open_regular(path)?
        .take((MAX_FILE + 1) as u64)
        .read_to_end(&mut ciphertext)?;
    if ciphertext.len() > MAX_FILE {
        return Err("backup too large".into());
    }
    let decoder = age::Decryptor::new_buffered(ciphertext.as_slice())?;
    if !decoder.is_scrypt() {
        return Err("expected a passphrase-encrypted age backup".into());
    }
    let purpose = if verify {
        entry::Purpose::Verify
    } else {
        entry::Purpose::Open
    };
    let key = read_key(console, purpose, paths)?;
    let recovered = decrypt(decoder, &key)?;
    drop(key);
    screen::check_cancelled()?;
    if verify {
        loop {
            let expected = console.ask("Original master passphrase: ")?;
            if expected.trim().is_empty() {
                continue;
            }
            if bool::from(recovered.as_bytes().ct_eq(expected.as_bytes())) {
                return console.show("Verified. Passphrase matches.");
            }
            console.show("Passphrase mismatch. Try again or press Esc to cancel.")?;
        }
    } else {
        console.reveal(&recovered)
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().unwrap_or_default();
    let command = command.to_str().ok_or(HELP)?;
    if matches!(command, "-V" | "--version") {
        if args.next().is_some() {
            return Err(HELP.into());
        }
        println!("shardage {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if matches!(command, "" | "help" | "-h" | "--help") {
        println!("{HELP}");
        return Ok(());
    }
    if !matches!(command, "seal" | "reseal" | "open" | "verify" | "derive") {
        return Err(HELP.into());
    }
    if !io::stderr().is_terminal() || !io::stdin().is_terminal() {
        return Err(
            "use a private interactive terminal without input or stderr redirection".into(),
        );
    }
    let mut shares = Vec::new();
    let mut file = None;
    let mut scheme = None;
    while let Some(arg) = args.next() {
        if arg == "-s" || arg == "--share" {
            if command == "seal" || shares.len() == 16 {
                return Err(HELP.into());
            }
            let path = args
                .next()
                .filter(|p| !p.is_empty() && !p.as_encoded_bytes().starts_with(b"-"))
                .ok_or("expected a file path after --share")?;
            shares.push(PathBuf::from(path));
        } else if command == "derive" || arg.as_encoded_bytes().starts_with(b"-") {
            return Err(HELP.into());
        } else if file.is_none() {
            file = Some(arg);
        } else if command == "seal" && scheme.is_none() {
            scheme = Some(policy(arg.to_str().ok_or(HELP)?)?);
        } else {
            return Err(HELP.into());
        }
    }
    if command == "derive" {
        let _session = screen::Session::start()?;
        return derive(&mut Terminal::default(), &shares);
    }
    let path = Path::new(file.as_deref().ok_or(HELP)?);
    let _session = screen::Session::start()?;
    match command {
        "seal" => seal(&mut Terminal::default(), path, scheme.unwrap_or((2, 3))),
        "reseal" => reseal(&mut Terminal::default(), path, &shares),
        _ => recover(&mut Terminal::default(), path, command == "verify", &shares),
    }
}

#[cfg(unix)]
fn suppress_core_dumps() {
    use rustix::process::{Resource, Rlimit, setrlimit};

    // Best effort: keep recovery available even under restrictive policies.
    let _ = setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    );

    // Linux ignores RLIMIT_CORE for dumps piped to a handler.
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    }
}

fn main() -> ExitCode {
    #[cfg(unix)]
    suppress_core_dumps();

    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("shardage: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Script {
        answers: VecDeque<String>,
        printed: Vec<String>,
    }
    impl Console for Script {
        fn menu(&mut self, status: &[Status], _: usize, _: usize) -> Result<Choice> {
            Ok(match status.iter().position(|s| s.checked == 0) {
                Some(i) if !status[i].viewed => Choice::Show(i),
                Some(i) => Choice::Check(i, false),
                None => Choice::Finish,
            })
        }
        fn sheet(&mut self, share: &str, _: usize, _: Option<u8>) -> Result<()> {
            self.show(share)
        }
        fn reveal(&mut self, text: &str) -> Result<()> {
            self.show(text)
        }
        fn share(&mut self, _: &entry::Set, expected: Option<&SheetCheck>) -> Result<Mnemonic> {
            if let Some(check) = expected.filter(|_| self.answers.is_empty()) {
                return Ok(Mnemonic::new(
                    (0..check.positions.len())
                        .map(|i| check.word(i))
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_ascii_uppercase(),
                ));
            }
            self.ask("")
        }
        fn ask(&mut self, _: &str) -> Result<Mnemonic> {
            Ok(Mnemonic::new(
                self.answers.pop_front().expect("unexpected prompt"),
            ))
        }
        fn show(&mut self, text: &str) -> Result<()> {
            if text.split_whitespace().count() == 33 {
                // Simulate a transcription error followed by a corrected entry.
                self.answers.push_back("typo".into());
            }
            self.printed.push(text.into());
            Ok(())
        }
    }

    #[test]
    fn sampling() -> Result<()> {
        let line = shardage::wordlist()[..33].join(" ");
        for _ in 0..100 {
            let spot = SheetCheck::new(&line, 1, Some(3), false)?;
            assert_eq!(spot.positions.len(), 4);
            assert!(spot.positions.windows(2).all(|p| p[0] < p[1]));
            assert!(spot.positions[3] < 33);
        }
        assert_eq!(
            SheetCheck::new(&line, 1, Some(3), true)?.positions,
            (0..33).collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn policy_bounds() {
        assert_eq!(policy("3/5").unwrap(), (3, 5));
        for invalid in ["1/3", "0/1", "4/3", "2/17", "3", "2/3/4"] {
            assert!(policy(invalid).is_err());
        }
    }

    #[test]
    fn reject_recipient_backup_before_prompting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("recipient.age");
        let recipient = age::pq::Identity::generate().to_public();
        std::fs::write(&path, age::encrypt(&recipient, b"example")?)?;
        let mut user = Script::default();
        for verify in [false, true] {
            let err = recover(&mut user, &path, verify, &[]).unwrap_err();
            assert_eq!(
                err.to_string(),
                "expected a passphrase-encrypted age backup"
            );
            assert!(user.printed.is_empty());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn publish_through_symlinked_parent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias)?;
        let path = alias.join("backup.age");
        let mut pending = prepare_backup(&path)?;
        pending.write_all(b"example")?;
        publish(pending, &path, b"example")?;
        assert_eq!(std::fs::read(dir.path().join("backup.age"))?, b"example");
        Ok(())
    }

    #[test]
    fn backup_lifecycle() -> Result<()> {
        const TEXT: &str = "  테스트, sample phrase!  ";
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("backup.age");
        let mut user = Script::default();
        user.answers.extend([TEXT.into(), "different".into()]);
        assert!(seal(&mut user, &path, (2, 3)).is_err());
        assert!(!path.exists());
        user.answers.extend([TEXT.into(), TEXT.into()]);
        seal(&mut user, &path, (2, 3))?;
        assert!(seal(&mut user, &path, (2, 3)).is_err());
        let mut file = std::fs::read(&path)?;
        assert!(file.starts_with(b"age-encryption.org/v1\n-> scrypt "));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }
        let shares: Vec<_> = user
            .printed
            .iter()
            .filter(|s| s.split_whitespace().count() == 33)
            .cloned()
            .collect();
        assert_eq!(shares.len(), 3);
        user.printed.clear();
        let pair = || [shares[2].clone(), shares[0].clone()];
        user.answers.extend(pair());
        user.answers
            .extend([String::new(), "wrong".into(), TEXT.into()]);
        recover(&mut user, &path, true, &[])?;
        assert!(user.answers.is_empty());
        assert!(user.printed.iter().all(|line| !line.contains(TEXT)));
        user.answers.extend(pair());
        recover(&mut user, &path, false, &[])?;
        assert_eq!(user.printed.last().unwrap(), TEXT);
        user.printed.clear();
        user.answers
            .extend([shares[1].clone(), shares[1].clone(), String::new()]);
        assert!(recover(&mut user, &path, false, &[]).is_err());
        *file.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &file)?;
        user.answers.extend(pair());
        assert!(recover(&mut user, &path, false, &[]).is_err());
        assert!(user.printed.iter().all(|s| !s.contains(TEXT)));
        assert!(reseal(&mut user, &path, &[]).is_err());
        assert_eq!(std::fs::read(&path)?, file);
        std::fs::remove_file(&path)?;
        user.answers.extend(pair());
        user.answers.extend([TEXT.into(), "wrong".into()]);
        assert!(reseal(&mut user, &path, &[]).is_err());
        assert!(!path.exists());
        user.answers.extend(pair());
        user.answers.extend([TEXT.into(), TEXT.into()]);
        reseal(&mut user, &path, &[])?;
        user.answers
            .extend([shares[1].clone(), shares[2].clone(), TEXT.into()]);
        recover(&mut user, &path, true, &[])?;
        assert!(user.printed.iter().all(|s| !s.contains(TEXT)));
        user.answers.extend(pair());
        recover(&mut user, &path, false, &[])?;
        assert_eq!(user.printed.last().unwrap(), TEXT);
        std::fs::remove_file(path)?;
        Ok(())
    }
}
