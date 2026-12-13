use super::Result;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use slip39::{Mnemonic, wordlist};
use std::fmt::Write as _;
use std::io::{self, Write};
use zeroize::Zeroizing;

// All candidates are public dictionary entries. Keep the selected sequence in
// a fixed-size, wiped buffer and never echo earlier words while editing.
fn candidates(prefix: &str) -> &'static [&'static str] {
    let words = wordlist();
    let start = words.partition_point(|w| *w < prefix);
    let rest = &words[start..];
    &rest[..rest.partition_point(|w| w.starts_with(prefix))]
}

fn word(prefix: &str) -> Option<&'static str> {
    let matches = candidates(prefix);
    match matches {
        [only] => Some(only),
        _ => None,
    }
}

#[derive(Default)]
pub(super) struct Set {
    pub lines: Vec<Mnemonic>,
    pub threshold: usize,
    pub prefill: bool,
}
impl Set {
    pub fn prefix(&self) -> Option<&str> {
        self.lines
            .first()
            .filter(|_| self.prefill)
            .map(|s| s.as_str())
    }

    fn check_header(&self, words: &[&str]) -> std::result::Result<(), (&'static str, usize)> {
        if let Some(first) = self.lines.first() {
            if !first
                .split_whitespace()
                .take(3)
                .eq(words[..3].iter().copied())
            {
                return Err(("Different backup", 0));
            }
            if self
                .lines
                .iter()
                .any(|s| s.split_whitespace().nth(3) == Some(words[3]))
            {
                return Err(("Duplicate share", 3));
            }
        }
        // In a single group, the low four bits of word 4 encode threshold - 1.
        let fourth = wordlist()
            .binary_search(&words[3])
            .map_err(|_| ("Unknown word", 3))?;
        let required = (fourth & 15) + 1;
        if self.threshold != 0 && self.threshold != required {
            return Err(("Different threshold", 3));
        }
        Ok(())
    }

    pub fn accept(&mut self, mut line: Mnemonic) -> slip39::Result<()> {
        line.make_ascii_lowercase();
        if line.split_whitespace().count() != 33 {
            return Err("Expected 33 words");
        }
        let required = slip39::single_group_threshold(&line)?;
        let mut words = line.split_whitespace();
        let header: [&str; 4] = std::array::from_fn(|_| words.next().unwrap());
        self.check_header(&header).map_err(|(reason, _)| reason)?;
        self.threshold = required.into();
        self.lines.push(line);
        Ok(())
    }
}

pub(super) fn read(
    set: &Set,
    expected: Option<&super::SheetCheck>,
    mut revisit: impl FnMut(&super::SheetCheck) -> Result<()>,
) -> Result<Mnemonic> {
    let mut selected = Zeroizing::new([0u16; 33]);
    let total = expected.map_or(33, |check| check.positions.len());
    let mut pos = 0;
    if let Some(first) = set.prefix() {
        for w in first.split_whitespace().take(3) {
            selected[pos] = wordlist().binary_search(&w).map_err(|_| "invalid prefix")? as u16;
            pos += 1;
        }
    }
    let mut prefix = Mnemonic::new(String::with_capacity(9));
    let mut message = "";
    let mut out = io::stderr().lock();
    let mut row = Mnemonic::new(String::with_capacity(96));
    let mut columns = usize::from(crossterm::terminal::size()?.0).saturating_sub(1);
    loop {
        row.clear();
        if let Some(check) = expected.filter(|_| total < 33) {
            write!(
                row,
                "Check {}/{total}   Word {:02}  {}",
                pos + 1,
                check.positions[pos] + 1,
                prefix.as_str()
            )?;
        } else {
            write!(row, "{:02}/33  {}", pos + 1, prefix.as_str())?;
        }
        if !message.is_empty() {
            write!(row, "  {message}")?;
        } else if !prefix.is_empty() {
            match candidates(&prefix) {
                [] => write!(row, "  No match")?,
                [single] => write!(row, "  -> {single}")?,
                many if many.len() <= 4
                    && row.len() + many.iter().map(|w| w.len() + 2).sum::<usize>() <= columns =>
                {
                    for w in many {
                        write!(row, "  {w}")?;
                    }
                }
                many => write!(row, "  {} matches", many.len())?,
            }
        }
        // All prompts, prefixes and dictionary entries are ASCII.
        write!(out, "\r\x1b[2K{}", &row[..row.len().min(columns)])?;
        out.flush()?;
        let key = match crate::screen::next_event()? {
            Event::Resize(width, _) => {
                columns = usize::from(width).saturating_sub(1);
                continue;
            }
            Event::Key(key) => key,
            _ => continue,
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        message = "";
        match key.code {
            KeyCode::Esc => return Err("cancelled".into()),
            KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Err("cancelled".into());
            }
            KeyCode::F(2) if key.kind == KeyEventKind::Press => {
                if let Some(check) = expected {
                    revisit(check)?;
                    columns = usize::from(crossterm::terminal::size()?.0).saturating_sub(1);
                }
            }
            KeyCode::Backspace => {
                prefix.pop();
            }
            KeyCode::Left if key.kind == KeyEventKind::Press && pos > 0 => {
                if prefix.is_empty() {
                    pos -= 1;
                } else {
                    message = "Clear word first";
                }
            }
            KeyCode::Char(c)
                if c.is_ascii_alphabetic()
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if prefix.len() < 9 {
                    prefix.push(c.to_ascii_lowercase());
                } else {
                    message = "Too long";
                }
            }
            KeyCode::Char(' ') | KeyCode::Enter | KeyCode::Tab => {
                if prefix.is_empty() {
                    continue;
                }
                let Some(full) = word(&prefix) else {
                    message = if !candidates(&prefix).is_empty() {
                        "Multiple matches. Keep typing"
                    } else {
                        "No match. Check spelling"
                    };
                    continue;
                };
                if expected.is_some_and(|check| check.word(pos) != full) {
                    message = "Check this word";
                    prefix.clear();
                    continue;
                }
                selected[pos] = wordlist().binary_search(&full).unwrap() as u16;
                prefix.clear();
                if pos == 3 && expected.is_none() {
                    let header: [&str; 4] =
                        std::array::from_fn(|i| wordlist()[selected[i] as usize]);
                    if let Err((reason, restart)) = set.check_header(&header) {
                        pos = restart;
                        message = reason;
                        continue;
                    }
                    let needed = (selected[3] & 15) + 1;
                    if set.lines.is_empty() {
                        write!(
                            out,
                            "\r\x1b[2KHeader: {needed} required (pending checksum)\r\n"
                        )?;
                    }
                }
                pos += 1;
                if pos == total {
                    let mut line = Mnemonic::new(String::with_capacity(33 * 9));
                    for &index in &selected[..total] {
                        if !line.is_empty() {
                            line.push(' ');
                        }
                        line.push_str(wordlist()[index as usize]);
                    }
                    return Ok(line);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unique_prefixes_resolve() {
        assert_eq!(wordlist().len(), 1024);
        for &w in wordlist() {
            assert!(w.len() <= 8);
            for len in 1..=w.len() {
                let prefix = &w[..len];
                let unique = wordlist().iter().filter(|s| s.starts_with(prefix)).count() == 1;
                assert_eq!(word(prefix), unique.then_some(w), "{prefix}");
            }
        }
        assert_eq!(word("ac"), None);
        assert_eq!(word("aca"), Some("academic"));
        assert_eq!(word("acadz"), None);
    }

    #[test]
    fn retry_preserves_checked_shares() {
        let shares = slip39::split(&[42; 32], b"", 1, &[(3, 5)], 1)
            .unwrap()
            .remove(0);
        let mut set = Set::default();
        set.accept(shares[4].clone()).unwrap();
        assert_eq!(set.threshold, 3);
        assert_eq!(set.accept(shares[4].clone()), Err("Duplicate share"));
        let mut corrupted = shares[0].split_whitespace().collect::<Vec<_>>();
        corrupted[32] = if corrupted[32] == "acid" {
            "acne"
        } else {
            "acid"
        };
        assert_eq!(
            set.accept(Mnemonic::new(corrupted.join(" "))),
            Err("invalid checksum")
        );
        assert_eq!(set.lines.len(), 1);
        set.accept(shares[2].clone()).unwrap();
        set.accept(shares[0].clone()).unwrap();
        assert_eq!(set.lines.len(), set.threshold);
    }
}
