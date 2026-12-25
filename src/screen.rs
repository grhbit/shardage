//! Keep secret output off the primary terminal screen.
use super::{MAX_TEXT, Result};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    style::{Color, ResetColor, SetForegroundColor as Ink},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use shardage::Mnemonic;
use std::io::{self, Write};

// A screen change must never re-enable echo while the user can type ahead.
pub struct Session;

#[cfg(unix)]
static CANCELLED: std::sync::LazyLock<std::sync::Arc<std::sync::atomic::AtomicBool>> =
    std::sync::LazyLock::new(Default::default);

impl Session {
    pub fn start() -> io::Result<Self> {
        #[cfg(unix)]
        for signal in [
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
            signal_hook::consts::SIGINT,
        ] {
            // This CLI runs one session per process. Signal handlers only set a flag.
            signal_hook::flag::register(signal, std::sync::Arc::clone(&CANCELLED))?;
        }
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Discard unread input before returning the terminal to the shell.
        #[cfg(unix)]
        let _ = rustix::termios::tcflush(io::stdin(), rustix::termios::QueueSelector::IFlush);
        let _ = terminal::disable_raw_mode();
    }
}

pub fn check_cancelled() -> io::Result<()> {
    #[cfg(unix)]
    if CANCELLED.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
    }
    Ok(())
}

pub fn next_event() -> io::Result<Event> {
    loop {
        check_cancelled()?;
        if event::poll(std::time::Duration::from_millis(100))? {
            return event::read();
        }
    }
}

struct Screen;
impl Screen {
    fn enter() -> Result<Self> {
        if std::env::var_os("TERM").as_deref() == Some("dumb".as_ref()) {
            return Err("a terminal with alternate screen support is required".into());
        }
        let screen = Self;
        execute!(io::stderr(), EnterAlternateScreen, Hide)?;
        Ok(screen)
    }
    fn clear(&self) -> io::Result<()> {
        execute!(io::stderr(), Clear(ClearType::All), MoveTo(0, 0))
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            io::stderr(),
            ResetColor,
            Clear(ClearType::All),
            MoveTo(0, 0),
            Show,
            LeaveAlternateScreen
        );
    }
}

// Raw mode delivers Ctrl+C as a key. Restore the terminal even on errors.
struct PasswordMode;
impl Drop for PasswordMode {
    fn drop(&mut self) {
        let _ = execute!(io::stderr(), event::DisableBracketedPaste);
        let _ = write!(io::stderr(), "\r\n");
    }
}

fn control_shortcut(modifiers: KeyModifiers) -> bool {
    modifiers.difference(KeyModifiers::SHIFT) == KeyModifiers::CONTROL
}

pub(super) fn is_interrupt(key: event::KeyEvent) -> bool {
    matches!(key.code, KeyCode::Char('c' | 'C' | 'd' | 'D')) && control_shortcut(key.modifiers)
}

fn password_modifiers(modifiers: KeyModifiers, windows: bool) -> bool {
    // Windows reports AltGr as Ctrl+Alt, including for shifted characters.
    let mods = modifiers.difference(KeyModifiers::SHIFT);
    mods.is_empty() || (windows && mods == (KeyModifiers::CONTROL | KeyModifiers::ALT))
}

pub fn password(prompt: &str) -> Result<Mnemonic> {
    let _guard = PasswordMode;
    execute!(io::stderr(), event::EnableBracketedPaste)?;
    write!(io::stderr(), "{prompt}")?;
    let mut text = Mnemonic::new(String::with_capacity(MAX_TEXT));
    loop {
        match next_event()? {
            Event::Paste(value) => {
                let value = Mnemonic::new(value);
                // Crossterm decodes pasted bytes lossily. Never accept a
                // replacement character that could have come from invalid UTF-8.
                if value.contains(char::REPLACEMENT_CHARACTER) {
                    return Err(
                        "ambiguous UTF-8 paste (U+FFFD). Type the passphrase instead.".into(),
                    );
                }
                if value.chars().any(char::is_control) {
                    return Err("passphrase contains a control character".into());
                }
                if value.len() > MAX_TEXT - text.len() {
                    return Err("passphrase exceeds 4096 UTF-8 bytes".into());
                }
                text.push_str(&value);
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Esc => return Err("cancelled".into()),
                _ if is_interrupt(key) => {
                    return Err("cancelled".into());
                }
                KeyCode::Enter => return Ok(text),
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Tab | KeyCode::BackTab => {
                    return Err("tabs are not allowed in a passphrase".into());
                }
                KeyCode::Char(c)
                    if !c.is_control() && password_modifiers(key.modifiers, cfg!(windows)) =>
                {
                    if text.len() + c.len_utf8() > MAX_TEXT {
                        return Err("passphrase exceeds 4096 UTF-8 bytes".into());
                    }
                    text.push(c);
                }
                KeyCode::Modifier(_) => {}
                _ => return Err("unsupported passphrase input".into()),
            },
            _ => {}
        }
    }
}

enum Action {
    Interrupt,
    ToggleHex,
    Previous,
    Next,
    Continue,
    Cancel,
    Resize,
}
fn wait() -> io::Result<Action> {
    loop {
        match next_event()? {
            Event::Resize(..) => return Ok(Action::Resize),
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => return Ok(Action::Continue),
                KeyCode::F(3) => return Ok(Action::ToggleHex),
                KeyCode::Left => return Ok(Action::Previous),
                KeyCode::Right => return Ok(Action::Next),
                KeyCode::Esc => return Ok(Action::Cancel),
                _ if is_interrupt(key) => {
                    return Ok(Action::Interrupt);
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn ambiguous_display_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' |
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

#[cfg(unix)]
pub(super) fn export(
    index: usize,
    words: &str,
    reserved: Option<&std::path::Path>,
) -> Result<bool> {
    let screen = Screen::enter()?;
    let mut out = io::stderr();
    let _guard = PasswordMode;
    execute!(out, event::EnableBracketedPaste)?;
    const MAX_PATH_BYTES: usize = 4096;
    let mut path = String::new();
    let mut rejected = false;
    let mut review: Option<super::Destination> = None;
    let mut error = String::new();
    loop {
        screen.clear()?;
        let (width, height) = terminal::size()?;
        let fits = width >= 54 && height >= 19;
        let mut visible = fits;
        if !fits {
            write!(out, "Resize to 54 x 19 or larger.")?;
        } else if let Some(dest) = &review {
            let display = dest.path.to_string_lossy();
            // Allow for double-width characters. Never confirm a scrolled-off path.
            visible = display.len() + 2 <= usize::from(width - 1) * usize::from(height - 12);
            if visible {
                write!(
                    out,
                    "SHARDAGE    REVIEW SHEET {index}\r\n\r\nAbsolute destination:\r\n|{display}|\r\n\r\nNew file only   |   33 words   |   Plaintext\r\nThis file remains even if you cancel later.\r\n\r\n[N] Edit path   [Esc] Back\r\nWrite plaintext sheet {index}? [y/N]"
                )?;
            } else {
                write!(
                    out,
                    "Enlarge the terminal to review the full path.\r\n[N] Edit path   [Esc] Back"
                )?;
            }
        } else {
            write!(
                out,
                "SHARDAGE    SAVE SHEET {index}\r\n\r\nPlaintext. Keep separate from other sheets.\r\n\r\nDestination filename (literal path):\r\n|{path}|\r\n\r\n[Enter] Review   [Ctrl+U] Clear   [Esc] Back\r\n{error}"
            )?;
        }
        out.flush()?;
        let key = match next_event()? {
            Event::Paste(value) if fits && review.is_none() && !rejected => {
                if value.contains(char::REPLACEMENT_CHARACTER)
                    || value.len() > MAX_PATH_BYTES - path.len()
                    || value.chars().any(ambiguous_display_char)
                {
                    rejected = true;
                    error = "Invalid or oversized path. Press Ctrl+U to reset.".into();
                } else {
                    error.clear();
                    path.push_str(&value);
                }
                continue;
            }
            Event::Key(k) if k.kind != KeyEventKind::Release => k,
            _ => continue,
        };
        if is_interrupt(key) {
            return Err("cancelled".into());
        }
        if key.code == KeyCode::Esc {
            return Ok(false);
        }
        if !fits || matches!(key.code, KeyCode::Modifier(_)) {
            continue;
        }
        // Never offer a truncated or filtered path for confirmation.
        if rejected {
            if matches!(key.code, KeyCode::Char('u' | 'U')) && control_shortcut(key.modifiers) {
                rejected = false;
                path.clear();
                error.clear();
            }
            continue;
        }
        error.clear();
        if !visible && !matches!(key.code, KeyCode::Char('n' | 'N')) {
            continue;
        }
        if let Some(dest) = review.take() {
            if confirmed(key) {
                check_cancelled()?;
                match super::save_sheet(&dest, words) {
                    Ok(None) => return Ok(true),
                    Ok(Some(e)) => loop {
                        screen.clear()?;
                        write!(
                            out,
                            "Sheet {index} saved, but directory sync failed.\r\n{e}\r\nVerify the file before relying on it.\r\n[Enter] Back"
                        )?;
                        out.flush()?;
                        match wait()? {
                            Action::Continue | Action::Cancel => return Ok(true),
                            Action::Interrupt => return Err("cancelled".into()),
                            _ => continue,
                        }
                    },
                    Err(e) => error = format!("Save failed: {e}"),
                }
            }
            continue;
        }
        match key.code {
            KeyCode::Enter if !path.trim().is_empty() => {
                match super::sheet_destination(path.as_ref(), reserved) {
                    Ok(dest)
                        if dest
                            .path
                            .to_str()
                            .is_some_and(|s| !s.chars().any(ambiguous_display_char)) =>
                    {
                        review = Some(dest)
                    }
                    Ok(_) => error = "Cannot display this path safely.".into(),
                    Err(e) => error = format!("Save failed: {e}"),
                }
            }
            KeyCode::Backspace => {
                path.pop();
            }
            KeyCode::Char('u' | 'U') if control_shortcut(key.modifiers) => path.clear(),
            KeyCode::Char(c)
                if !c.is_control()
                    && !key.modifiers.intersects(
                        KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER,
                    ) =>
            {
                if ambiguous_display_char(c) || c.len_utf8() > MAX_PATH_BYTES - path.len() {
                    rejected = true;
                    error = "Invalid or oversized path. Press Ctrl+U to reset.".into();
                } else {
                    path.push(c);
                }
            }
            _ => {}
        }
    }
}

fn menu_modifiers(modifiers: KeyModifiers) -> bool {
    KeyModifiers::SHIFT.contains(modifiers)
}

fn confirmed(key: event::KeyEvent) -> bool {
    key.kind == KeyEventKind::Press
        && matches!(key.code, KeyCode::Char('y' | 'Y'))
        && menu_modifiers(key.modifiers)
}

pub(super) fn menu(
    status: &[super::Status],
    threshold: usize,
    mut selected: usize,
) -> Result<super::Choice> {
    use super::Choice;
    enum Mode {
        Browse,
        Check,
        Confirm,
        Save,
    }
    let screen = Screen::enter()?;
    let mut out = io::stderr();
    let highest = status.iter().rposition(|s| s.provided);
    let sealing = highest.is_none();
    let unchecked = status.iter().filter(|s| s.checked == 0).count();
    let mut mode = Mode::Browse;
    let mut message = "";
    let mut digits = String::new();
    loop {
        screen.clear()?;
        let (width, height) = terminal::size()?;
        let fits = width >= 54 && height >= 19;
        if fits {
            let title = if sealing { "SEAL" } else { "DERIVE" };
            write!(out, "  SHARDAGE   {title}    Threshold {threshold}\r\n\r\n")?;
            for col in 0..status.len().div_ceil(8) {
                execute!(out, MoveTo(col as u16 * 26, 2))?;
                write!(
                    out,
                    "  No.  Viewed {}Checked",
                    if cfg!(unix) { "Saved " } else { "" }
                )?;
            }
            for (i, s) in status.iter().enumerate() {
                execute!(out, MoveTo((i / 8 * 26) as u16, (3 + i % 8) as u16))?;
                if i == selected {
                    execute!(out, Ink(Color::Cyan))?;
                }
                let cursor = if i == selected { ">" } else { " " };
                let mark = if highest.is_some_and(|h| i > h) {
                    "?"
                } else {
                    " "
                };
                write!(out, "{cursor} {:02}{mark}  ", i + 1)?;
                if s.provided {
                    write!(out, "Provided")?;
                } else {
                    write!(out, "{:<7}", if s.viewed { "Yes" } else { "No" })?;
                    #[cfg(unix)]
                    write!(out, "{:<5}", if s.saved { "Yes" } else { "No" })?;
                    write!(out, "{:2}/33", s.checked)?;
                }
                execute!(out, ResetColor)?;
            }
            execute!(out, MoveTo(0, 12))?;
            if sealing {
                write!(
                    out,
                    "{}",
                    if cfg!(unix) {
                        "Show or save each sheet before finishing."
                    } else {
                        "Show each sheet before finishing."
                    }
                )?;
            } else {
                write!(out, "? May issue a NEW sheet. Check your labels.")?;
            }
            execute!(out, MoveTo(0, 14))?;
            match mode {
                Mode::Browse => write!(
                    out,
                    "[Up/Down] Select   Number: {digits}{}\r\n[Enter] Show   [F2] Check   [F3] Finish   [Esc] {}\r\n{message}",
                    if cfg!(unix) { "   [F4] Save sheet" } else { "" },
                    if sealing { "Cancel" } else { "Exit" }
                )?,
                Mode::Check => write!(
                    out,
                    "Sheet {}   [4] Spot check   [A] All 33   [Esc] Back",
                    selected + 1
                )?,
                Mode::Save => write!(
                    out,
                    "Unchecked sheets: {unchecked} of {}.\r\nSave anyway? [y/N]",
                    status.len()
                )?,
                Mode::Confirm => write!(
                    out,
                    "{} [y/N]",
                    if sealing && cfg!(unix) {
                        "Cancel seal? Saved sheets remain."
                    } else if sealing {
                        "Cancel seal without saving?"
                    } else {
                        "Exit and forget the entered sheets?"
                    }
                )?,
            }
        } else {
            write!(out, "Resize to 54 x 19 or larger.")?;
        }
        out.flush()?;
        let key = match next_event()? {
            Event::Key(k) if k.kind == KeyEventKind::Press => k,
            _ => continue,
        };
        if is_interrupt(key) {
            return Err("cancelled".into());
        }
        if !fits || matches!(key.code, KeyCode::Modifier(_)) {
            continue;
        }
        message = "";
        match mode {
            Mode::Save => {
                if confirmed(key) {
                    return Ok(Choice::Finish);
                }
                mode = Mode::Browse;
            }
            Mode::Confirm => {
                if confirmed(key) {
                    return if sealing {
                        Err("cancelled".into())
                    } else {
                        Ok(Choice::Finish)
                    };
                }
                mode = Mode::Browse;
            }
            Mode::Check => match key.code {
                KeyCode::Esc => mode = Mode::Browse,
                KeyCode::Char('4') if menu_modifiers(key.modifiers) => {
                    return Ok(Choice::Check(selected, false));
                }
                KeyCode::Char('a' | 'A') if menu_modifiers(key.modifiers) => {
                    return Ok(Choice::Check(selected, true));
                }
                _ => {}
            },
            Mode::Browse => match key.code {
                KeyCode::Esc => {
                    digits.clear();
                    mode = Mode::Confirm;
                }
                KeyCode::F(3) => {
                    if sealing && status.iter().any(|s| !s.viewed && !s.saved) {
                        message = if cfg!(unix) {
                            "Show or save every sheet first."
                        } else {
                            "Show every sheet first."
                        };
                    } else if sealing && unchecked > 0 {
                        digits.clear();
                        mode = Mode::Save;
                    } else {
                        return Ok(Choice::Finish);
                    }
                }
                KeyCode::Up | KeyCode::Down => {
                    digits.clear();
                    let step = if key.code == KeyCode::Up {
                        status.len() - 1
                    } else {
                        1
                    };
                    loop {
                        selected = (selected + step) % status.len();
                        if !status[selected].provided {
                            break;
                        }
                    }
                }
                KeyCode::Char(c)
                    if menu_modifiers(key.modifiers) && c.is_ascii_digit() && digits.len() < 3 =>
                {
                    digits.push(c)
                }
                KeyCode::Backspace => {
                    digits.pop();
                }
                KeyCode::F(4) if !cfg!(unix) => continue,
                KeyCode::Enter | KeyCode::F(2) | KeyCode::F(4) => {
                    if !digits.is_empty() {
                        let n = digits.parse::<usize>()?;
                        digits.clear();
                        if n == 0 || n > status.len() || status[n - 1].provided {
                            message = "Choose an available sheet.";
                            continue;
                        }
                        selected = n - 1;
                    }
                    #[cfg(unix)]
                    if key.code == KeyCode::F(4) {
                        return Ok(Choice::Export(selected));
                    }
                    if key.code == KeyCode::Enter {
                        return Ok(Choice::Show(selected));
                    }
                    if !status[selected].viewed {
                        message = "Show this sheet first.";
                    } else {
                        mode = Mode::Check;
                    }
                }
                _ => {}
            },
        }
    }
}

pub fn sheet(share: &str, index: usize, count: Option<u8>) -> Result<()> {
    check_cancelled()?;
    let screen = Screen::enter()?;
    show_sheet(&screen, share, index, count)
}

fn show_sheet(screen: &Screen, share: &str, index: usize, count: Option<u8>) -> Result<()> {
    let mut out = io::stderr().lock();
    execute!(out, Hide)?;
    loop {
        screen.clear()?;
        let (width, height) = terminal::size()?;
        let fits = width >= 54 && height >= 19;
        if fits {
            let x = (width - 50) / 2;
            let y = (height - 19) / 2;
            execute!(out, MoveTo(x, y), Ink(Color::Cyan))?;
            write!(out, "SHARDAGE    COPY TO PAPER")?;
            execute!(out, ResetColor, MoveTo(x, y + 2))?;
            write!(out, "Sheet {index}")?;
            if let Some(n) = count {
                write!(out, " of {n}")?;
            }
            write!(out, "     33 words     Read down columns")?;
            for (i, word) in share.split_whitespace().enumerate() {
                let i = i as u16;
                execute!(
                    out,
                    MoveTo(x + 17 * (i / 11), y + 4 + i % 11),
                    Ink(Color::Cyan)
                )?;
                write!(out, "{:02} ", i + 1)?;
                execute!(out, ResetColor)?;
                write!(out, "{word}")?;
            }
            execute!(out, MoveTo(x, y + 16))?;
            write!(out, "Copy this sheet before continuing.")?;
            execute!(out, MoveTo(x, y + 18), Ink(Color::Green))?;
            write!(out, "[Enter/Esc] Back")?;
            execute!(out, ResetColor)?;
        } else {
            write!(out, "Resize to 54 x 19 or larger.")?;
        }
        out.flush()?;
        match wait()? {
            Action::Continue if fits => return Ok(()),
            Action::Interrupt => return Err("cancelled".into()),
            Action::Cancel if fits => return Ok(()),
            _ => {}
        }
    }
}

pub fn input(
    set: &crate::entry::Set,
    expected: Option<&super::SheetCheck>,
    retry: Option<&str>,
) -> Result<shardage::Mnemonic> {
    check_cancelled()?;
    let screen = Screen::enter()?;
    // Reuse the active alternate screen so the input editor keeps its state.
    let draw = || -> Result<()> {
        screen.clear()?;
        let mut out = io::stderr();
        let title = if let Some(check) = expected {
            if check.positions.len() == 33 {
                "STRICT  /  Check all 33 words"
            } else {
                "SPOT CHECK  /  4 random words from paper"
            }
        } else {
            use crate::entry::Purpose;
            match set.purpose {
                Purpose::Open => "RECOVER  /  Enter all 33 words",
                Purpose::Verify => "VERIFY  /  Enter all 33 words",
                Purpose::Reseal => "RESEAL  /  Enter all 33 words",
                Purpose::Derive => "DERIVE  /  Enter all 33 words",
            }
        };
        write!(out, "  SHARDAGE    {title}\r\n\r\n")?;
        write!(
            out,
            "  Space/Enter accepts    Esc backs out\r\n  Backspace deletes    Left goes back when empty\r\n"
        )?;
        if expected.is_some() {
            write!(out, "  [F2] Show this sheet again\r\n")?;
        }
        if let Some(reason) = retry {
            write!(out, "  {reason}\r\n")?;
        }
        if !set.lines.is_empty() {
            write!(
                out,
                "  Accepted {}/{}   Start at word 1.\r\n",
                set.lines.len(),
                set.threshold
            )?;
        }
        write!(out, "\r\n")?;
        execute!(out, Show)?;
        Ok(())
    };
    draw()?;
    crate::entry::read(set, expected, |check| {
        show_sheet(&screen, check.share, check.index, check.count)?;
        draw()
    })
}

pub fn reveal(text: &str) -> Result<()> {
    check_cancelled()?;
    let screen = Screen::enter()?;
    let warn = text.chars().any(ambiguous_display_char);
    let mut hex_view = false;
    let mut page: usize = 0;
    loop {
        screen.clear()?;
        let (width, height) = terminal::size()?;
        let mut out = io::stderr().lock();
        if width < 48 || height < 8 {
            write!(out, "Resize to 48 x 8 or larger. Esc cancels.")?;
        } else if hex_view {
            let per_line = usize::from(width - 1) / 3;
            let per_page = per_line * usize::from(height - 5);
            let pages = text.len().div_ceil(per_page);
            page = page.min(pages - 1);
            write!(
                out,
                "UTF-8 HEX    Page {}/{}    Left/Right to page\r\n\r\n",
                page + 1,
                pages
            )?;
            for line in text.as_bytes()[page * per_page..]
                .chunks(per_line)
                .take(usize::from(height - 5))
            {
                for byte in line {
                    write!(out, "{byte:02x} ")?;
                }
                write!(out, "\r\n")?;
            }
            write!(out, "\r\n[F3] Text    [Enter] Hide and close")?;
        } else {
            let cells = 2 + text
                .chars()
                .map(|c| if c.is_ascii() { 1usize } else { 2 })
                .sum::<usize>();
            write!(
                out,
                "PASSPHRASE   {} UTF-8 bytes   Inside | |\r\n\r\n",
                text.len()
            )?;
            if warn {
                write!(out, "Bidi or invisible characters. Check F3 hex.\r\n")?;
            }
            if cells > usize::from(width - 1) * usize::from(height - 5 - u16::from(warn)) {
                write!(out, "Enlarge terminal or press F3 for exact bytes.")?;
            } else {
                write!(out, "|{text}|")?;
            }
            write!(out, "\r\n\r\n[F3] UTF-8 hex    [Enter] Hide and close")?;
        }
        out.flush()?;
        match wait()? {
            Action::Interrupt | Action::Cancel | Action::Continue => return Ok(()),
            Action::ToggleHex => {
                hex_view = !hex_view;
                page = 0;
            }
            Action::Previous => page = page.saturating_sub(1),
            Action::Next => page = page.saturating_add(1),
            Action::Resize => page = 0,
        }
    }
}

#[test]
fn confirmation_requires_unmodified_or_shifted_press() {
    let yes = |mods| event::KeyEvent::new(KeyCode::Char('Y'), mods);
    assert!(confirmed(yes(KeyModifiers::SHIFT)));
    assert!(confirmed(event::KeyEvent::new(
        KeyCode::Char('y'),
        KeyModifiers::NONE
    )));
    for modifier in [
        KeyModifiers::CONTROL,
        KeyModifiers::ALT,
        KeyModifiers::SUPER,
    ] {
        assert!(!confirmed(yes(modifier | KeyModifiers::SHIFT)));
    }
    assert!(!confirmed(event::KeyEvent {
        kind: KeyEventKind::Repeat,
        ..yes(KeyModifiers::NONE)
    }));
}

#[test]
fn distinguish_control_shortcuts_from_altgr() {
    let ctrl = KeyModifiers::CONTROL;
    let altgr = ctrl | KeyModifiers::ALT;
    for shift in [KeyModifiers::NONE, KeyModifiers::SHIFT] {
        for c in ['c', 'C', 'd', 'D'] {
            let key = |mods| event::KeyEvent::new(KeyCode::Char(c), mods | shift);
            assert!(is_interrupt(key(ctrl)));
            assert!(!is_interrupt(key(altgr)));
        }
        assert!(password_modifiers(altgr | shift, true));
        assert!(!password_modifiers(altgr | shift, false));
        assert!(!password_modifiers(ctrl | shift, true));
        assert!(!password_modifiers(
            altgr | KeyModifiers::SUPER | shift,
            true
        ));
    }
}
