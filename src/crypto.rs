use super::{Bytes, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Prf = Hmac<Sha256>;

pub(crate) fn crypt(
    input: &[u8],
    pass: &[u8],
    id: u16,
    ext: bool,
    exp: u8,
    decrypt: bool,
) -> Result<Bytes> {
    if !pass.iter().all(|b| (32..=126).contains(b)) {
        return Err("passphrase must be printable ASCII");
    }
    let half = input.len() / 2;
    let mut left = Bytes::new(input[..half].to_vec());
    let mut right = Bytes::new(input[half..].to_vec());
    let mut key = Bytes::new(vec![0; pass.len() + 1]);
    key[1..].copy_from_slice(pass);
    let mut salt = Bytes::new(Vec::with_capacity(half + 8));
    if !ext {
        salt.extend_from_slice(b"shamir");
        salt.extend_from_slice(&id.to_be_bytes());
    }
    let prefix = salt.len();
    let mut mask = Bytes::new(vec![0; half]);
    for i in 0..4 {
        key[0] = if decrypt { 3 - i } else { i };
        salt.truncate(prefix);
        salt.extend_from_slice(&right);
        pbkdf2::pbkdf2::<Prf>(&key, &salt, 2500 << exp, &mut mask)
            .map_err(|_| "invalid KDF key")?;
        for (byte, m) in left.iter_mut().zip(mask.iter()) {
            *byte ^= m;
        }
        std::mem::swap(&mut left, &mut right);
    }
    let mut output = Bytes::new(Vec::with_capacity(input.len()));
    output.extend_from_slice(&right);
    output.extend_from_slice(&left);
    Ok(output)
}

// GF(256) modulo x^8 + x^4 + x^3 + x + 1. Avoid secret-indexed tables.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    product
}

fn inverse(x: u8) -> u8 {
    debug_assert_ne!(x, 0);
    let mut y = x;
    for _ in 0..6 {
        y = mul(mul(y, y), x);
    }
    mul(y, y) // x^254
}

pub(crate) type Point = (u8, Bytes);

fn interpolate(points: &[Point], x: u8) -> Bytes {
    let mut out = Bytes::new(vec![0; points[0].1.len()]);
    for (i, value) in points {
        let (mut num, mut den) = (1, 1);
        for (j, _) in points {
            if i != j {
                num = mul(num, x ^ j);
                den = mul(den, i ^ j);
            }
        }
        let weight = mul(num, inverse(den));
        for (dst, b) in out.iter_mut().zip(value.iter()) {
            *dst ^= mul(*b, weight);
        }
    }
    out
}

fn digest(key: &[u8], secret: &[u8]) -> Zeroizing<[u8; 4]> {
    let mut mac = Prf::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(secret);
    let mut tag = Zeroizing::new([0; 4]);
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(mac.finalize().into_bytes().into());
    tag.copy_from_slice(&digest[..4]);
    tag
}

fn random(len: usize) -> Result<Bytes> {
    let mut data = Bytes::new(vec![0; len]);
    getrandom::fill(&mut data).map_err(|_| "OS randomness unavailable")?;
    Ok(data)
}

pub(crate) fn split(t: u8, n: u8, secret: Bytes) -> Result<Vec<Point>> {
    if t == 1 {
        return Ok((0..n).map(|i| (i, secret.clone())).collect());
    }
    let mut points = Vec::with_capacity(n as usize);
    for i in 0..t - 2 {
        points.push((i, random(secret.len())?));
    }
    let mut d = random(secret.len())?;
    let tag = digest(&d[4..], &secret);
    d[..4].copy_from_slice(&*tag);
    points.push((254, d));
    points.push((255, secret));
    let rest: Vec<_> = (t - 2..n).map(|i| (i, interpolate(&points, i))).collect();
    points.truncate((t - 2) as usize);
    points.extend(rest);
    Ok(points)
}

pub(crate) fn recover(mut points: Vec<Point>) -> Result<Bytes> {
    if points.len() == 1 {
        return Ok(points.remove(0).1);
    }
    checked_secret(&points)
}

fn checked_secret(points: &[Point]) -> Result<Bytes> {
    let secret = interpolate(points, 255);
    let d = interpolate(points, 254);
    if !bool::from(d[..4].ct_eq(&*digest(&d[4..], &secret))) {
        return Err("invalid share digest");
    }
    Ok(secret)
}

// Caller validates the threshold, distinct indices and equal lengths.
pub(crate) fn derive(points: &[Point], index: u8) -> Result<Bytes> {
    drop(checked_secret(points)?);
    Ok(interpolate(points, index))
}
