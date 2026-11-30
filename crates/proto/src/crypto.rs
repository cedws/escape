use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{
    ChaCha20Poly1305, Key as AeadKey, KeyInit, Nonce, XChaCha20Poly1305, XNonce,
};
use rand::Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const AEAD_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

const KDF_CONTEXT: &[u8] = b"escape-v2-master-key";
const SESSION_C2S_CONTEXT: &[u8] = b"escape-v2-session-c2s";
const SESSION_S2C_CONTEXT: &[u8] = b"escape-v2-session-s2c";

#[derive(Clone)]
pub struct Key([u8; KEY_LEN]);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

impl Key {
    fn xcipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(AeadKey::from_slice(&self.0))
    }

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

fn derive_directional(
    context: &[u8],
    master: &Key,
    session: &[u8; 4],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Key {
    let mut hasher = Sha256::new();
    hasher.update(context);
    hasher.update(master.0);
    hasher.update(session);
    hasher.update((client_nonce.len() as u32).to_be_bytes());
    hasher.update(client_nonce);
    hasher.update((server_nonce.len() as u32).to_be_bytes());
    hasher.update(server_nonce);
    let digest = hasher.finalize();
    let mut bytes = [0u8; KEY_LEN];
    bytes.copy_from_slice(&digest);
    Key(bytes)
}

pub fn derive_session_keys(
    master: &Key,
    session: &[u8; 4],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> (Key, Key) {
    let c2s = derive_directional(
        SESSION_C2S_CONTEXT,
        master,
        session,
        client_nonce,
        server_nonce,
    );
    let s2c = derive_directional(
        SESSION_S2C_CONTEXT,
        master,
        session,
        client_nonce,
        server_nonce,
    );
    (c2s, s2c)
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

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub fn seal(key: &Key, associated_data: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = key
        .xcipher()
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
    let nonce = XNonce::from_slice(nonce_bytes);
    key.xcipher()
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

pub fn seal_seq(
    key: &Key,
    seq: u64,
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce_bytes = seq_nonce(seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    key.cipher()
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::Encrypt)
}

pub fn open_seq(
    key: &Key,
    seq: u64,
    associated_data: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Short);
    }
    let nonce_bytes = seq_nonce(seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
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
    fn seal_seq_roundtrip_and_direction_separation() {
        let master = derive_key("shared secret");
        let (c2s, s2c) = derive_session_keys(&master, &[1, 2, 3, 4], b"cnonce", b"snonce");
        let ct = seal_seq(&c2s, 42, b"mux", b"secret data").unwrap();
        assert_eq!(ct.len(), b"secret data".len() + TAG_LEN);
        assert_eq!(open_seq(&c2s, 42, b"mux", &ct).unwrap(), b"secret data");
        assert_eq!(open_seq(&c2s, 43, b"mux", &ct), Err(CryptoError::Decrypt));
        assert_eq!(open_seq(&s2c, 42, b"mux", &ct), Err(CryptoError::Decrypt));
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
        assert_eq!(open_seq(&key, 0, b"", &[0u8; 4]), Err(CryptoError::Short));
    }
}
