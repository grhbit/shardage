use super::{Bytes, Mnemonic, Result};
use std::sync::LazyLock;
use zeroize::Zeroizing;

pub(crate) static WORDS: LazyLock<Vec<&str>> =
    LazyLock::new(|| include_str!("wordlist.txt").lines().collect());

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub id: u16,
    pub ext: bool,
    pub exp: u8,
    pub threshold: u8,
    pub count: u8,
}

pub(crate) struct Share {
    pub header: Header,
    pub group: u8,
    pub index: u8,
    pub required: u8,
    pub value: Bytes,
}

fn checksum(ext: bool, words: &[u16]) -> u32 {
    const GEN: [u32; 10] = [
        0xe0e040, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009, 0x1c0c2412, 0x38086c24, 0x3090fc48,
        0x21b1f890, 0x3f3f120,
    ];
    let prefix = if ext { "shamir_extendable" } else { "shamir" };
    let mut state = 1u32;
    for word in prefix.bytes().map(u16::from).chain(words.iter().copied()) {
        let high = state >> 20;
        state = ((state & 0xfffff) << 10) ^ u32::from(word);
        for (i, g) in GEN.iter().enumerate() {
            state ^= g & 0u32.wrapping_sub((high >> i) & 1);
        }
    }
    state ^ 1
}

impl Share {
    pub fn encode(&self) -> Mnemonic {
        let h = self.header;
        let size = (self.value.len() * 8).div_ceil(10);
        let mut words = Zeroizing::new(Vec::with_capacity(size + 7));
        words.push(h.id >> 5);
        words.push(((h.id & 31) << 5) | ((h.ext as u16) << 4) | u16::from(h.exp));
        let mut meta = 0u32;
        for n in [
            self.group,
            h.threshold - 1,
            h.count - 1,
            self.index,
            self.required - 1,
        ] {
            meta = (meta << 4) | u32::from(n);
        }
        words.push((meta >> 10) as u16);
        words.push((meta & 1023) as u16);
        let mut bits = size * 10 - self.value.len() * 8;
        let mut acc = 0u32;
        for &byte in self.value.iter() {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            if bits >= 10 {
                bits -= 10;
                words.push(((acc >> bits) & 1023) as u16);
            }
        }
        words.extend([0; 3]);
        let check = checksum(h.ext, &words);
        for i in 0..3 {
            words[size + 4 + i] = ((check >> (20 - 10 * i)) & 1023) as u16;
        }
        let mut line = Mnemonic::new(String::with_capacity(words.len() * 9));
        for &w in words.iter() {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(WORDS[w as usize]);
        }
        line
    }

    pub fn decode(line: &str) -> Result<Self> {
        let mut words = Zeroizing::new(Vec::with_capacity(super::MAX_WORDS));
        for word in line.split_whitespace() {
            if words.len() == super::MAX_WORDS {
                return Err("mnemonic exceeds 59 words");
            }
            let i = WORDS
                .binary_search_by(|candidate| {
                    candidate
                        .bytes()
                        .cmp(word.bytes().map(|b| b.to_ascii_lowercase()))
                })
                .map_err(|_| "unknown mnemonic word")?;
            words.push(i as u16);
        }
        if words.len() < 20 {
            return Err("mnemonic too short");
        }
        let ext = words[1] & 16 != 0;
        if checksum(ext, &words) != 0 {
            return Err("invalid checksum");
        }
        let meta = (u32::from(words[2]) << 10) | u32::from(words[3]);
        let group = (meta >> 16) as u8;
        let header = Header {
            id: (words[0] << 5) | (words[1] >> 5),
            ext,
            exp: (words[1] & 15) as u8,
            threshold: ((meta >> 12) & 15) as u8 + 1,
            count: ((meta >> 8) & 15) as u8 + 1,
        };
        if group >= header.count || header.threshold > header.count {
            return Err("invalid group metadata");
        }
        let data = &words[4..words.len() - 3];
        let padding = data.len() * 10 % 16;
        if padding > 8 || data[0] >> (10 - padding) != 0 {
            return Err("invalid padding");
        }
        let mut value = Bytes::new(Vec::with_capacity((data.len() * 10 - padding) / 8));
        let mut acc = 0u32;
        let mut bits = 0;
        for (i, &word) in data.iter().enumerate() {
            acc = (acc << 10) | u32::from(word);
            bits += if i == 0 { 10 - padding } else { 10 };
            while bits >= 8 {
                bits -= 8;
                value.push((acc >> bits) as u8);
            }
        }
        Ok(Self {
            header,
            group,
            index: ((meta >> 4) & 15) as u8,
            required: (meta & 15) as u8 + 1,
            value,
        })
    }
}
