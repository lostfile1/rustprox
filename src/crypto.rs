//! Thin wrappers over the few primitives rustprox uses.
//!
//! X25519 for key agreement, ChaCha20(-Poly1305) for encryption, BLAKE2s for
//! hashing and key derivation, AES-256 as a 16-byte permutation for tunnel IVs.

use aes::cipher::{BlockDecrypt, BlockEncrypt};
use aes::Aes256;
use blake2::digest::{Digest, KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac256};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use rand_core::{OsRng, RngCore};

pub type Key = [u8; 32];
pub const TAG_LEN: usize = 16;

/// Fill an array with OS randomness.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_u64() -> u64 {
    u64::from_le_bytes(random())
}

/// Hash the concatenation of `parts`, each length-prefixed so boundaries are unambiguous.
pub fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update((p.len() as u32).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Derive a labelled subkey from `key`.
pub fn kdf(key: &Key, label: &[u8]) -> Key {
    let mut m = <Blake2sMac256 as KeyInit>::new_from_slice(key).expect("32-byte key");
    Mac::update(&mut m, label);
    m.finalize().into_bytes().into()
}

/// AEAD seal with a 12-byte nonce. Output is `plaintext.len() + TAG_LEN` bytes.
pub fn seal(key: &Key, nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), plaintext)
        .expect("encrypt")
}

pub fn open(key: &Key, nonce: &[u8; 12], ciphertext: &[u8]) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), ciphertext)
        .ok()
}

/// AEAD with a 24-byte nonce (safe to pick at random) and associated data.
pub fn xseal(key: &Key, nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encrypt")
}

pub fn xopen(key: &Key, nonce: &[u8; 24], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

/// XOR `buf` with the ChaCha20 keystream for (`key`, `nonce`).
pub fn stream_xor(key: &Key, nonce: &[u8; 12], buf: &mut [u8]) {
    ChaCha20::new(key.into(), nonce.into()).apply_keystream(buf);
}

/// Keyed permutation over 16-byte IVs, and its inverse.
pub fn iv_forward(key: &Key, iv: &mut [u8; 16]) {
    Aes256::new(key.into()).encrypt_block(iv.into());
}

pub fn iv_backward(key: &Key, iv: &mut [u8; 16]) {
    Aes256::new(key.into()).decrypt_block(iv.into());
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip_and_tamper() {
        let k = random();
        let mut ct = seal(&k, &[0; 12], b"hello");
        assert_eq!(open(&k, &[0; 12], &ct).unwrap(), b"hello");
        ct[0] ^= 1;
        assert!(open(&k, &[0; 12], &ct).is_none());
    }

    #[test]
    fn iv_permutation_inverts() {
        let k = random();
        let orig: [u8; 16] = random();
        let mut iv = orig;
        iv_forward(&k, &mut iv);
        assert_ne!(iv, orig);
        iv_backward(&k, &mut iv);
        assert_eq!(iv, orig);
    }

    #[test]
    fn hex_roundtrip() {
        let b: [u8; 32] = random();
        assert_eq!(from_hex::<32>(&to_hex(&b)), Some(b));
        assert_eq!(from_hex::<32>("zz"), None);
    }
}
