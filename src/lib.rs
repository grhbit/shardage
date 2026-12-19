#![doc = include_str!("../README.md")]
//! SLIP-0039 grouped secret sharing. Passphrases are not authenticated.
mod crypto;
mod mnemonic;
use mnemonic::{Header, Share};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Local key size policy, independent of the SLIP-39 wire format.
pub const MAX_SECRET_BYTES: usize = 64;
pub const MAX_WORDS: usize = 7 + (MAX_SECRET_BYTES * 8).div_ceil(10);
pub const DEFAULT_MAX_EXPONENT: u8 = 5;

pub type Bytes = Zeroizing<Vec<u8>>;
pub type Mnemonic = Zeroizing<String>;
pub type Result<T> = std::result::Result<T, &'static str>;

/// Generate extendable shares. Each group is (required members, total members).
/// The exponent is in 0..=15 and doubles the KDF work at each step.
pub fn split(
    secret: &[u8],
    passphrase: &[u8],
    threshold: u8,
    groups: &[(u8, u8)],
    exponent: u8,
) -> Result<Vec<Vec<Mnemonic>>> {
    if !(16..=MAX_SECRET_BYTES).contains(&secret.len()) || !secret.len().is_multiple_of(2) {
        return Err("expected an even number of bytes, 16 through 64");
    }
    if exponent > 15 {
        return Err("invalid iteration exponent");
    }
    if groups.len() > 16 || threshold == 0 || usize::from(threshold) > groups.len() {
        return Err("invalid group threshold or count");
    }
    for &(t, n) in groups {
        if t == 0 || t > n || n > 16 || (t == 1 && n != 1) {
            return Err("invalid member threshold or count");
        }
    }
    let id = getrandom::u32().map_err(|_| "OS randomness unavailable")? as u16 & 0x7fff;
    let header = Header {
        id,
        ext: true,
        exp: exponent,
        threshold,
        count: groups.len() as u8,
    };
    let encrypted = crypto::crypt(secret, passphrase, id, true, exponent, false)?;
    let mut output = Vec::new();
    for ((group, part), &(required, n)) in crypto::split(threshold, header.count, encrypted)?
        .into_iter()
        .zip(groups)
    {
        let mut members = Vec::new();
        for (index, value) in crypto::split(required, n, part)? {
            members.push(
                Share {
                    header,
                    group,
                    index,
                    required,
                    value,
                }
                .encode(),
            );
        }
        output.push(members);
    }
    Ok(output)
}

/// Supply exactly the required groups and members, in any order.
/// A wrong passphrase returns a different secret without an error.
/// Rejects exponents above DEFAULT_MAX_EXPONENT before running PBKDF2.
pub fn combine<S: AsRef<str>>(lines: &[S], passphrase: &[u8]) -> Result<Bytes> {
    combine_with_limit(lines, passphrase, DEFAULT_MAX_EXPONENT)
}

/// Raise the exponent limit only for trusted backups. Each step doubles KDF cost.
pub fn combine_with_limit<S: AsRef<str>>(
    lines: &[S],
    passphrase: &[u8],
    max_exponent: u8,
) -> Result<Bytes> {
    if max_exponent > 15 {
        return Err("invalid maximum exponent");
    }
    if lines.is_empty() || lines.len() > 256 {
        return Err("expected 1 to 256 shares");
    }
    let mut groups = BTreeMap::new();
    let mut common = None;
    for line in lines {
        let s = Share::decode(line.as_ref())?;
        if s.header.exp > max_exponent {
            return Err("iteration exponent exceeds recovery limit");
        }
        let info = (s.header, s.value.len());
        if *common.get_or_insert(info) != info {
            return Err("inconsistent shares");
        }
        let (required, members) = groups
            .entry(s.group)
            .or_insert_with(|| (s.required, BTreeMap::new()));
        if *required != s.required {
            return Err("inconsistent member thresholds");
        }
        if members.insert(s.index, s.value).is_some() {
            return Err("duplicate member");
        }
    }
    let (h, _) = common.ok_or("missing shares")?;
    if groups.len() != usize::from(h.threshold) {
        return Err("expected exactly the group threshold");
    }
    let mut points = Vec::new();
    for (index, (required, members)) in groups {
        if members.len() != usize::from(required) {
            return Err("expected exactly the member threshold");
        }
        points.push((index, crypto::recover(members.into_iter().collect())?));
    }
    crypto::crypt(
        &crypto::recover(points)?,
        passphrase,
        h.id,
        h.ext,
        h.exp,
        true,
    )
}

/// Ordered 10-bit SLIP-39 dictionary for interactive entry.
pub fn wordlist() -> &'static [&'static str] {
    &mnemonic::WORDS
}

/// Validate one complete share and return the member threshold for a single-group backup.
pub fn single_group_threshold(line: &str) -> Result<u8> {
    let share = Share::decode(line)?;
    if share.header.count != 1 {
        return Err("expected a single-group backup");
    }
    if share.header.exp > DEFAULT_MAX_EXPONENT {
        return Err("iteration exponent exceeds recovery limit");
    }
    Ok(share.required)
}

/// One-based number printed on a sheet.
pub fn sheet_number(line: &str) -> Result<u8> {
    Ok(Share::decode(line)?.index + 1)
}

/// Reconstruct a single-group member by one-based number. SLIP-39 does
/// not record the original total, so this can also issue a new member.
pub fn derive<S: AsRef<str>>(lines: &[S], number: u8) -> Result<Mnemonic> {
    if !(1..=16).contains(&number) || !(2..16).contains(&lines.len()) {
        return Err("expected 2 to 15 shares and a sheet number from 1 to 16");
    }
    let index = number - 1;
    let required = lines.len() as u8;
    let mut common = None;
    let mut points = Vec::with_capacity(lines.len());
    for line in lines {
        let s = Share::decode(line.as_ref())?;
        if s.header.count != 1 || s.required != required {
            return Err("expected exactly the threshold of a single group");
        }
        let info = (s.header, s.value.len());
        if *common.get_or_insert(info) != info {
            return Err("inconsistent shares");
        }
        if s.index == index || points.iter().any(|(i, _)| *i == s.index) {
            return Err("duplicate or already supplied member");
        }
        points.push((s.index, s.value));
    }
    Ok(Share {
        header: common.ok_or("missing shares")?.0,
        group: 0,
        required,
        index,
        value: crypto::derive(&points, index)?,
    }
    .encode())
}
