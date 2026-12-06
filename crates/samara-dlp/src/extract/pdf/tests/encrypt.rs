// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! A small encryptor for the tests: the standard security handler's
//! encrypting side (ISO 32000-1 7.6.3, ISO 32000-2 7.6.4), written from
//! the specification apart from the reader in `pdf/crypt.rs` (it takes any
//! user password, computes revision 6's modulus another way, and shares no
//! code with it). Files it makes are cross-checked against files another
//! PDF library encrypted: see `known_answers` in the tests.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use md5::{Digest, Md5};
use rc4::{Rc4, StreamCipher};
use sha2::{Sha256, Sha384, Sha512};

const PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

/// The object number the encryption dictionary is written as.
pub const ENC: u32 = 99;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Scheme {
    /// V1 R2: RC4, 40 bits.
    R2,
    /// V2 R3: RC4 of `bits`.
    R3(usize),
    /// V4 R4, the `/V2` crypt filter: RC4, 128 bits.
    R4Rc4,
    /// V4 R4, `/AESV2`: AES-128.
    R4Aes,
    /// V5 R5 (deprecated) and R6, `/AESV3`: AES-256.
    R5,
    R6,
}

pub const ALL: [Scheme; 7] = [
    Scheme::R2,
    Scheme::R3(40),
    Scheme::R3(128),
    Scheme::R4Rc4,
    Scheme::R4Aes,
    Scheme::R5,
    Scheme::R6,
];

#[derive(Clone, Copy)]
pub struct Opts {
    pub user: &'static [u8],
    /// Strings left unencrypted (`/StrF /Identity`, V4 and V5).
    pub identity_strings: bool,
    /// `/EncryptMetadata false` (V4 and V5).
    pub plain_metadata: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            user: b"",
            identity_strings: false,
            plain_metadata: false,
        }
    }
}

pub struct Enc {
    pub scheme: Scheme,
    pub opts: Opts,
    key: Vec<u8>,
    id0: Vec<u8>,
    /// The encryption dictionary.
    pub dict: String,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::from("<");
    for c in b {
        s.push_str(&format!("{c:02x}"));
    }
    s.push('>');
    s
}

/// Made-up bytes, the same each run.
fn junk(seed: &str, n: usize) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(&Md5::digest(format!("{seed}{i}")));
        i += 1;
    }
    out.truncate(n);
    out
}

fn rc4(key: &[u8], data: &mut [u8]) {
    Rc4::new_from_slice(key).unwrap().apply_keystream(data);
}

fn cbc<C>(c: &C, iv: [u8; 16], data: &[u8]) -> Vec<u8>
where
    C: BlockCipherEncrypt + aes::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>,
{
    assert_eq!(data.len() % 16, 0);
    let mut out = vec![];
    let mut prev = iv;
    for chunk in data.chunks(16) {
        let mut b = Block::default();
        for i in 0..16 {
            b[i] = chunk[i] ^ prev[i];
        }
        c.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        out.extend_from_slice(&b);
    }
    out
}

/// Algorithm 2.B, for any password and user key.
fn hash6(pw: &[u8], salt: &[u8], udata: &[u8]) -> Vec<u8> {
    let mut k = Sha256::new()
        .chain_update(pw)
        .chain_update(salt)
        .chain_update(udata)
        .finalize()
        .to_vec();
    let mut round = 0u32;
    loop {
        let mut k1 = vec![];
        for _ in 0..64 {
            k1.extend_from_slice(pw);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(udata);
        }
        let c = Aes128::new_from_slice(&k[..16]).unwrap();
        let e = cbc(&c, k[16..32].try_into().unwrap(), &k1);
        // The first 16 bytes as a number, modulo 3.
        let m = u128::from_be_bytes(e[..16].try_into().unwrap()) % 3;
        k = match m {
            0 => Sha256::digest(&e).to_vec(),
            1 => Sha384::digest(&e).to_vec(),
            _ => Sha512::digest(&e).to_vec(),
        };
        round += 1;
        if round >= 64 && u32::from(*e.last().unwrap()) + 32 <= round {
            break;
        }
    }
    k.truncate(32);
    k
}

impl Enc {
    pub fn new(scheme: Scheme, opts: Opts) -> Enc {
        let id0 = junk("id", 16);
        let p: i32 = -3904;
        let o = junk("owner", 32);
        let (v, r, n) = match scheme {
            Scheme::R2 => (1, 2, 5),
            Scheme::R3(bits) => (2, 3, bits / 8),
            Scheme::R4Rc4 | Scheme::R4Aes => (4, 4, 16),
            Scheme::R5 => (5, 5, 32),
            Scheme::R6 => (5, 6, 32),
        };
        let cfm = match scheme {
            Scheme::R4Rc4 => "/V2",
            Scheme::R4Aes => "/AESV2",
            _ => "/AESV3",
        };
        let strf = if opts.identity_strings {
            "/Identity"
        } else {
            "/StdCF"
        };
        let meta = if opts.plain_metadata {
            " /EncryptMetadata false"
        } else {
            ""
        };
        let (key, dict) = if r <= 4 {
            // Algorithm 2.
            let mut padded = opts.user.to_vec();
            padded.extend_from_slice(&PAD);
            padded.truncate(32);
            let mut h = Md5::new();
            h.update(&padded);
            h.update(&o);
            h.update((p as u32).to_le_bytes());
            h.update(&id0);
            if r == 4 && opts.plain_metadata {
                h.update([0xFF; 4]);
            }
            let mut d = h.finalize().to_vec();
            if r >= 3 {
                for _ in 0..50 {
                    d = Md5::digest(&d[..n]).to_vec();
                }
            }
            let key = d[..n].to_vec();
            // Algorithms 4 and 5.
            let u = if r == 2 {
                let mut u = PAD;
                rc4(&key, &mut u);
                u.to_vec()
            } else {
                let mut u = Md5::new()
                    .chain_update(PAD)
                    .chain_update(&id0)
                    .finalize()
                    .to_vec();
                for i in 0..20u8 {
                    let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
                    rc4(&k, &mut u);
                }
                u.extend_from_slice(&junk("u", 16));
                u
            };
            let filters = if v == 4 {
                format!(
                    " /CF << /StdCF << /CFM {cfm} /AuthEvent /DocOpen /Length 16 >> >> /StmF /StdCF /StrF {strf}{meta}"
                )
            } else {
                String::new()
            };
            let len = if v == 2 {
                format!(" /Length {}", n * 8)
            } else {
                String::new()
            };
            let dict = format!(
                "<< /Filter /Standard /V {v} /R {r}{len}{filters} /O {} /U {} /P {p} >>",
                hex(&o),
                hex(&u)
            );
            (key, dict)
        } else {
            // Algorithms 8 and 9 (user side): a random key, wrapped.
            let key = junk("file key", 32);
            let (vsalt, ksalt) = (junk("vsalt", 8), junk("ksalt", 8));
            let hash = |salt: &[u8]| {
                if r == 6 {
                    hash6(opts.user, salt, b"")
                } else {
                    Sha256::new()
                        .chain_update(opts.user)
                        .chain_update(salt)
                        .finalize()
                        .to_vec()
                }
            };
            let mut u = hash(&vsalt);
            u.extend_from_slice(&vsalt);
            u.extend_from_slice(&ksalt);
            let c = Aes256::new_from_slice(&hash(&ksalt)).unwrap();
            let ue = cbc(&c, [0; 16], &key);
            let dict = format!(
                "<< /Filter /Standard /V 5 /R {r} /Length 256 /CF << /StdCF << /CFM /AESV3 /AuthEvent /DocOpen /Length 32 >> >> /StmF /StdCF /StrF {strf}{meta} /O {} /U {} /OE {} /UE {} /Perms {} /P {p} >>",
                hex(&junk("o", 48)),
                hex(&u),
                hex(&junk("oe", 32)),
                hex(&ue),
                hex(&junk("perms", 16)),
            );
            (key, dict)
        };
        Enc {
            scheme,
            opts,
            key,
            id0,
            dict,
        }
    }

    fn aes(&self) -> bool {
        !matches!(self.scheme, Scheme::R2 | Scheme::R3(_) | Scheme::R4Rc4)
    }

    /// `data` of object `num` `gen_`, encrypted (Algorithm 1).
    pub fn encrypt(&self, num: u32, gen_: u16, data: &[u8]) -> Vec<u8> {
        let key = if matches!(self.scheme, Scheme::R5 | Scheme::R6) {
            self.key.clone()
        } else {
            let mut h = Md5::new();
            h.update(&self.key);
            h.update(&num.to_le_bytes()[..3]);
            h.update(gen_.to_le_bytes());
            if self.aes() {
                h.update(b"sAlT");
            }
            let d = h.finalize();
            d[..(self.key.len() + 5).min(16)].to_vec()
        };
        if !self.aes() {
            let mut out = data.to_vec();
            rc4(&key, &mut out);
            return out;
        }
        let iv: [u8; 16] = junk(&format!("iv{num}"), 16).try_into().unwrap();
        let mut padded = data.to_vec();
        let p = 16 - data.len() % 16;
        padded.extend(std::iter::repeat_n(p as u8, p));
        let body = if key.len() == 16 {
            cbc(&Aes128::new_from_slice(&key).unwrap(), iv, &padded)
        } else {
            cbc(&Aes256::new_from_slice(&key).unwrap(), iv, &padded)
        };
        [iv.to_vec(), body].concat()
    }

    /// A string of object `num`, as the file writes it.
    pub fn string(&self, num: u32, gen_: u16, s: &str) -> String {
        if self.opts.identity_strings {
            return hex(s.as_bytes());
        }
        hex(&self.encrypt(num, gen_, s.as_bytes()))
    }

    /// The trailer's entries for it.
    pub fn trailer(&self) -> String {
        format!(
            "/Encrypt {ENC} 0 R /ID [{} {}]",
            hex(&self.id0),
            hex(&self.id0)
        )
    }
}
