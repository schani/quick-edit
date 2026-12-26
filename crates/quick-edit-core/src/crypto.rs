//! Authenticated encryption primitives shared between native desktop and WASM PWA.
//!
//! File format: `MAGIC ("QE1\0") || 24-byte random nonce || XChaCha20-Poly1305 ciphertext`.
//! Associated data binds each ciphertext to its logical role (`state`, `workspace`, `sync`,
//! `doc:<id>`, S3 object key, or `quickedit-vault-v1`) so ciphertexts cannot be swapped.

use anyhow::{Result, anyhow};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use crate::state::TabId;

/// Marks an encrypted file; bumped if the format ever changes.
pub const MAGIC: &[u8; 4] = b"QE1\0";
pub const NONCE_LEN: usize = 24;
pub const VAULT_AAD: &[u8] = b"quickedit-vault-v1";

/// `MAGIC || nonce || ciphertext`, authenticated together with `aad` so a file
/// can't be passed off as another one.
pub fn seal_with(cipher: &XChaCha20Poly1305, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| anyhow!("no randomness: {err}"))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok([MAGIC.as_slice(), &nonce, &ciphertext].concat())
}

pub fn open_with(cipher: &XChaCha20Poly1305, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let rest = sealed
        .strip_prefix(MAGIC.as_slice())
        .filter(|rest| rest.len() >= NONCE_LEN)
        .ok_or_else(|| anyhow!("not encrypted by QuickEdit"))?;
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("decryption failed (wrong key or damaged data)"))
}

pub fn doc_aad(id: TabId) -> Vec<u8> {
    format!("doc:{id}").into_bytes()
}

/// Seals a secret vault blob (e.g. local encryption key + sync code) under a 256-bit
/// wrapping key (such as the 32-byte WebAuthn PRF output on iOS).
pub fn seal_vault(wrapping_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(wrapping_key.into());
    seal_with(&cipher, plaintext, VAULT_AAD)
}

/// Opens a secret vault blob sealed by [`seal_vault`].
pub fn open_vault(wrapping_key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(wrapping_key.into());
    open_with(&cipher, sealed, VAULT_AAD)
}

/// Generates a fresh 256-bit random key from the platform CSPRNG.
pub fn random_key() -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|err| anyhow!("no randomness: {err}"))?;
    Ok(key)
}
