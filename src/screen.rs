//! Keep secret output off the primary terminal screen.
use super::{MAX_TEXT, Result};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    style::{Color, ResetColor, SetForegroundColor as Ink},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use slip39::Mnemonic;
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
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Err("cancelled".into());
                }
                KeyCode::Enter => {
                    super::validate(&text)?;
                    return Ok(text);
                }
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Tab | KeyCode::BackTab => {
                    return Err("tabs are not allowed in a passphrase".into());
                }
                KeyCode::Char(c)
                    if !c.is_control()
                        && !key.modifiers.intersects(
                            KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER,
                        ) =>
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
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(Action::Cancel);
                }
                _ => {}
            },
            _ => {}
        }
    }
}

pub fn sheet(share: &str, index: usize, count: u8) -> Result<()> {
    check_cancelled()?;
    let screen = Screen::enter()?;
    show_sheet(&screen, share, index, count)
}

fn show_sheet(screen: &Screen, share: &str, index: usize, count: u8) -> Result<()> {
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
            write!(out, "SLIP-39    SEAL  /  COPY TO PAPER")?;
            execute!(out, ResetColor, MoveTo(x, y + 2))?;
            write!(
                out,
                "Sheet {index} of {count}     33 words     Read down columns"
            )?;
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
            write!(out, "[Enter] Hide and check     [Esc] Cancel")?;
            execute!(out, ResetColor)?;
        } else {
            write!(out, "Resize to 54 x 19 or larger. Esc cancels.")?;
        }
        out.flush()?;
        match wait()? {
            Action::Continue if fits => return Ok(()),
            Action::Cancel => return Err("cancelled".into()),
            _ => {}
        }
    }
}

pub fn input(
    set: &crate::entry::Set,
    expected: Option<&super::SheetCheck>,
    retry: Option<&str>,
) -> Result<slip39::Mnemonic> {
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
        } else if !set.prefill {
            "VERIFY  /  Enter all 33 words"
        } else {
            "RECOVER  /  Enter a share"
        };
        write!(out, "  SLIP-39    {title}\r\n\r\n")?;
        write!(
            out,
            "  Space/Enter accepts    Esc cancels\r\n  Backspace deletes    Left goes back when empty\r\n"
        )?;
        if expected.is_some() {
            write!(out, "  [F2] Show this sheet again\r\n")?;
        }
        if let Some(reason) = retry {
            write!(out, "  {reason}\r\n")?;
        }
        if !set.lines.is_empty() {
            let hint = if set.prefill {
                "Words 1-3 prefilled. Start at word 4."
            } else {
                "Verify all 33 words. Start at word 1."
            };
            write!(
                out,
                "  Accepted {}/{}   {hint}\r\n",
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
            if cells > usize::from(width - 1) * usize::from(height - 5) {
                write!(out, "Enlarge terminal or press F3 for exact bytes.")?;
            } else {
                write!(out, "|{text}|")?;
            }
            write!(out, "\r\n\r\n[F3] UTF-8 hex    [Enter] Hide and close")?;
        }
        out.flush()?;
        match wait()? {
            Action::Cancel | Action::Continue => return Ok(()),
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
