// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! The standard security handler (ISO 32000-1 7.6.3, ISO 32000-2 7.6.4),
//! with the empty user password only: a file that opens without a password
//! is read, one that needs a password is not, and no other password is
//! ever tried.
//!
//! The key is computed from the empty password and checked against the
//! file's `/U` value before it is used; if they don't match, the file needs
//! a real password and [`Crypt::open`] gives `None`. Revisions 2 to 4 (RC4
//! of 40 to 128 bits, and AES-128 through crypt filters) and 5 and 6
//! (AES-256) are read. Computing the key is a fixed amount of work: at
//! most 50 MD5 rounds and 20 RC4 passes over 32 bytes, or, for revision 6,
//! at most 288 rounds over at most 4 KiB.

use std::collections::HashMap;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use md5::{Digest, Md5};
use rc4::{Rc4, StreamCipher};
use sha2::{Sha256, Sha384, Sha512};

use super::{Doc, Obj};

/// The padding an empty password becomes (Algorithm 2, step a).
const PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

/// How strings or streams of one kind are encrypted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Method {
    /// Not encrypted (the `/Identity` crypt filter).
    Identity,
    Rc4,
    /// AES-128 with a key per object (`AESV2`), or AES-256 with the file
    /// key (`AESV3`).
    Aes,
}

#[derive(Debug)]
pub(super) struct Crypt {
    key: Vec<u8>,
    /// Revision 5 or 6: the file key is used as it is, for every object.
    v5: bool,
    pub strings: Method,
    pub streams: Method,
    /// Embedded files' streams (`/EFF`).
    pub embedded: Method,
    /// XMP metadata streams are encrypted too (`/EncryptMetadata`).
    pub metadata: bool,
    /// Named crypt filters, for a stream that names its own.
    filters: HashMap<Vec<u8>, Method>,
}

impl Crypt {
    /// The file's decryption, from its encryption dictionary and the first
    /// part of its identifier. `None` if it needs a password, or isn't
    /// encrypted in a way this reads.
    pub(super) fn open(doc: &Doc, enc: &Obj, id0: &[u8]) -> Option<Crypt> {
        let get = |k: &[u8]| enc.get(k).and_then(|o| doc.get(o));
        let int = |k: &[u8]| get(k).and_then(Obj::int);
        let bytes = |k: &[u8]| match get(k) {
            Some(Obj::Str(s)) => Some(s.as_slice()),
            _ => None,
        };
        if get(b"Filter").and_then(Obj::name) != Some(b"Standard") {
            return None;
        }
        let v = int(b"V").unwrap_or(0);
        let r = int(b"R")?;
        // (Only V4 and V5 can leave metadata unencrypted.)
        let metadata = v < 4 || !matches!(get(b"EncryptMetadata"), Some(Obj::Bool(false)));
        // Crypt filters by name (V4 and V5), and their key length in bits.
        let mut filters = HashMap::new();
        let mut cf_length = None;
        if v >= 4 {
            if let Some(Obj::Dict(cf)) = get(b"CF") {
                for (name, f) in cf {
                    let f = doc.get(f)?;
                    let m = match f.get(b"CFM").and_then(Obj::name) {
                        Some(b"V2") => Method::Rc4,
                        Some(b"AESV2" | b"AESV3") => Method::Aes,
                        // `None`: the reader is to decrypt it some other way.
                        _ => continue,
                    };
                    filters.insert(name.clone(), m);
                }
            }
            if let Some(stm) = get(b"StmF").and_then(Obj::name)
                && let Some(Obj::Dict(cf)) = get(b"CF")
                && let Some(f) = cf.iter().rev().find(|(k, _)| k == stm)
            {
                cf_length = doc
                    .get(&f.1)
                    .and_then(|f| f.get(b"Length"))
                    .and_then(Obj::int);
            }
        }
        let named = |k: &[u8]| -> Option<Method> {
            match get(k).and_then(Obj::name) {
                None => Some(Method::Identity),
                Some(n) => named(&filters, n),
            }
        };
        let (strings, streams, embedded) = match v {
            1 | 2 => (Method::Rc4, Method::Rc4, Method::Rc4),
            4 | 5 => {
                let streams = named(b"StmF")?;
                let embedded = match get(b"EFF") {
                    Some(_) => named(b"EFF")?,
                    None => streams,
                };
                (named(b"StrF")?, streams, embedded)
            }
            _ => return None,
        };
        let mut crypt = Crypt {
            key: vec![],
            v5: false,
            strings,
            streams,
            embedded,
            metadata,
            filters,
        };
        let o = bytes(b"O")?;
        let u = bytes(b"U")?;
        match r {
            2..=4 if v <= 4 => {
                let aes = [crypt.strings, crypt.streams, crypt.embedded].contains(&Method::Aes);
                let bits = match v {
                    1 => 40,
                    4 => match cf_length.unwrap_or(128) {
                        // Some writers give it in bytes.
                        // (Saturating: it may be any integer.)
                        l if l < 40 => l.saturating_mul(8),
                        l => l,
                    },
                    _ => int(b"Length").unwrap_or(40),
                };
                let n = if r == 2 {
                    5
                } else if aes {
                    16
                } else {
                    usize::try_from(bits / 8).ok()?.clamp(5, 16)
                };
                let p = int(b"P")? as i32 as u32;
                let key = key_r4(r, n, o, p, id0, metadata)?;
                if !check_r4(r, &key, u, id0) {
                    return None;
                }
                crypt.key = key;
            }
            5 | 6 if v == 5 => {
                let ue = bytes(b"UE")?;
                crypt.key = key_r6(r, u, ue)?;
                crypt.v5 = true;
            }
            _ => return None,
        }
        Some(crypt)
    }

    /// A named crypt filter's method; `None` for one not in the file.
    pub(super) fn named(&self, name: &[u8]) -> Option<Method> {
        named(&self.filters, name)
    }

    /// `data` of object `num`, generation `gen`, decrypted.
    pub(super) fn decrypt(&self, m: Method, num: u32, gen_: u16, data: &[u8]) -> Vec<u8> {
        match m {
            Method::Identity => data.to_vec(),
            Method::Rc4 => {
                let mut out = data.to_vec();
                if let Ok(mut c) = Rc4::new_from_slice(&self.object_key(num, gen_, false)) {
                    c.apply_keystream(&mut out);
                }
                out
            }
            Method::Aes if self.v5 => aes_cbc_decrypt(&self.key, data),
            Method::Aes => aes_cbc_decrypt(&self.object_key(num, gen_, true), data),
        }
    }

    /// Algorithm 1: the file key, the object's number and generation (and
    /// a salt for AES), hashed.
    fn object_key(&self, num: u32, gen_: u16, aes: bool) -> Vec<u8> {
        let mut h = Md5::new();
        h.update(&self.key);
        h.update(&num.to_le_bytes()[..3]);
        h.update(gen_.to_le_bytes());
        if aes {
            h.update(b"sAlT");
        }
        let d = h.finalize();
        d[..(self.key.len() + 5).min(16)].to_vec()
    }
}

fn named(filters: &HashMap<Vec<u8>, Method>, name: &[u8]) -> Option<Method> {
    if name == b"Identity" {
        return Some(Method::Identity);
    }
    filters.get(name).copied()
}

/// Algorithm 2: the file key from the empty password (revisions 2 to 4).
fn key_r4(r: i64, n: usize, o: &[u8], p: u32, id0: &[u8], metadata: bool) -> Option<Vec<u8>> {
    let o = o.get(..32)?;
    let mut h = Md5::new();
    h.update(PAD);
    h.update(o);
    h.update(p.to_le_bytes());
    h.update(id0);
    if r >= 4 && !metadata {
        h.update([0xFF; 4]);
    }
    let mut d = h.finalize();
    if r >= 3 {
        for _ in 0..50 {
            d = Md5::digest(&d[..n]);
        }
    }
    Some(d[..n].to_vec())
}

/// Algorithms 4 and 5 (revisions 2 to 4): whether `key` is the one the
/// empty password gives, by what it makes of the padding against `/U`.
fn check_r4(r: i64, key: &[u8], u: &[u8], id0: &[u8]) -> bool {
    let rc4 = |k: &[u8], b: &mut [u8]| {
        if let Ok(mut c) = Rc4::new_from_slice(k) {
            c.apply_keystream(b);
        }
    };
    if r == 2 {
        let mut b = PAD;
        rc4(key, &mut b);
        return u.get(..32) == Some(&b[..]);
    }
    let mut h = Md5::new();
    h.update(PAD);
    h.update(id0);
    let mut b: [u8; 16] = h.finalize().into();
    for i in 0..20u8 {
        let k: Vec<u8> = key.iter().map(|&c| c ^ i).collect();
        rc4(&k, &mut b);
    }
    u.get(..16) == Some(&b[..])
}

/// Revisions 5 and 6: check the empty password's hash against `/U`, then
/// unwrap the file key from `/UE`.
fn key_r6(r: i64, u: &[u8], ue: &[u8]) -> Option<Vec<u8>> {
    let (hash, rest) = u.get(..48)?.split_at(32);
    let (check_salt, key_salt) = rest.split_at(8);
    let ue = ue.get(..32)?;
    if hash_r6(r, check_salt) != hash {
        return None;
    }
    let k = hash_r6(r, key_salt);
    // AES-256, CBC with a zero IV, no padding.
    let c = Aes256::new_from_slice(&k).ok()?;
    let mut prev = [0u8; 16];
    let mut key = Vec::with_capacity(32);
    for block in ue.as_chunks::<16>().0 {
        let mut b = Block::from(*block);
        c.decrypt_block(&mut b);
        key.extend(b.iter().zip(prev).map(|(x, p)| x ^ p));
        prev.copy_from_slice(block);
    }
    Some(key)
}

/// The empty password's hash with `salt` (no user key: this is only ever
/// the user password). Revision 5 is SHA-256; revision 6 is Algorithm 2.B,
/// which ends by round 288 whatever the data.
fn hash_r6(r: i64, salt: &[u8]) -> [u8; 32] {
    let mut k: Vec<u8> = Sha256::digest(salt).to_vec();
    if r == 6 {
        let mut i = 0u32;
        loop {
            // The password (empty) and the user key (none) around K, 64 times.
            let k1 = k.repeat(64);
            let e = aes128_cbc_encrypt(&k[..16], &k[16..32], &k1);
            let m = e[..16].iter().map(|&b| u32::from(b)).sum::<u32>() % 3;
            k = match m {
                0 => Sha256::digest(&e).to_vec(),
                1 => Sha384::digest(&e).to_vec(),
                _ => Sha512::digest(&e).to_vec(),
            };
            i += 1;
            if i >= 64 && u32::from(e[e.len() - 1]) <= i - 32 {
                break;
            }
        }
    }
    let mut out = [0; 32];
    out.copy_from_slice(&k[..32]);
    out
}

/// AES-128-CBC, no padding (`data` is whole blocks).
fn aes128_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let Ok(c) = Aes128::new_from_slice(key) else {
        return vec![];
    };
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&iv[..16]);
    let mut out = Vec::with_capacity(data.len());
    for block in data.as_chunks::<16>().0 {
        let mut b = Block::default();
        for (o, (x, p)) in b.iter_mut().zip(block.iter().zip(prev)) {
            *o = x ^ p;
        }
        c.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        out.extend_from_slice(&b);
    }
    out
}

/// AES-CBC decryption, the IV first, PKCS#7 padding taken off when it is
/// there: a key of 16 bytes is AES-128, one of 32 AES-256. A damaged tail
/// (not a whole block) is dropped.
fn aes_cbc_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    if data.len() < 16 {
        return vec![];
    }
    let (iv, body) = data.split_at(16);
    let mut out = Vec::with_capacity(body.len());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut run = |dec: &dyn Fn(&mut Block)| {
        for block in body.as_chunks::<16>().0 {
            let mut b = Block::default();
            b.copy_from_slice(block);
            dec(&mut b);
            out.extend(b.iter().zip(prev).map(|(x, p)| x ^ p));
            prev.copy_from_slice(block);
        }
    };
    match key.len() {
        16 => {
            let Ok(c) = Aes128::new_from_slice(key) else {
                return vec![];
            };
            run(&|b| c.decrypt_block(b));
        }
        32 => {
            let Ok(c) = Aes256::new_from_slice(key) else {
                return vec![];
            };
            run(&|b| c.decrypt_block(b));
        }
        _ => return vec![],
    }
    if let Some(&p) = out.last()
        && (1..=16).contains(&p)
        && out.len() >= usize::from(p)
        && out[out.len() - usize::from(p)..].iter().all(|&b| b == p)
    {
        out.truncate(out.len() - usize::from(p));
    }
    out
}
