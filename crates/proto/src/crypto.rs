use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, KeyInit, Nonce};
use rand::Rng;
use sha2::{Digest, Sha256};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const AEAD_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

const KDF_CONTEXT: &[u8] = b"escape-v1-record-key";

#[derive(Clone, Copy)]
pub struct Key([u8; KEY_LEN]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

impl Key {
    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(AeadKey::from_slice(&self.0))
    }
}

pub fn derive_key(passphrase: &str) -> Key {
    let mut hasher = Sha256::new();
    hasher.update(KDF_CONTEXT);
    hasher.update(passphrase.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; KEY_LEN];
    bytes.copy_from_slice(&digest);
    Key(bytes)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("ciphertext is too short")]
    Short,
    #[error("decryption failed")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
}

pub fn seal(key: &Key, associated_data: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = key
        .cipher()
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open(key: &Key, associated_data: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < AEAD_OVERHEAD {
        return Err(CryptoError::Short);
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    key.cipher()
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = derive_key("correct horse battery staple");
        let blob = seal(&key, b"mux", b"hello encrypted world").unwrap();
        assert_eq!(blob.len(), b"hello encrypted world".len() + AEAD_OVERHEAD);
        let plain = open(&key, b"mux", &blob).unwrap();
        assert_eq!(plain, b"hello encrypted world");
    }

    #[test]
    fn associated_data_is_authenticated() {
        let key = derive_key("k");
        let blob = seal(&key, b"mux", b"payload").unwrap();
        assert_eq!(open(&key, b"tun", &blob), Err(CryptoError::Decrypt));
    }

    #[test]
    fn wrong_key_fails() {
        let a = derive_key("a");
        let b = derive_key("b");
        let blob = seal(&a, b"", b"payload").unwrap();
        assert_eq!(open(&b, b"", &blob), Err(CryptoError::Decrypt));
    }

    #[test]
    fn tampering_fails() {
        let key = derive_key("k");
        let mut blob = seal(&key, b"", b"payload").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert_eq!(open(&key, b"", &blob), Err(CryptoError::Decrypt));
    }

    #[test]
    fn short_blob_rejected() {
        let key = derive_key("k");
        assert_eq!(open(&key, b"", &[0u8; 4]), Err(CryptoError::Short));
    }
}
