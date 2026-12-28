use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

const M_COST: u32 = 65_536;
const T_COST: u32 = 3;
const P_COST: u32 = 1;

#[derive(Serialize, Deserialize)]
pub struct EncryptedWallet {
    pub version: u32,
    pub kdf: String,
    pub salt: String,
    pub nonce: String,
    pub cipher: String,
    pub payload: String,
}

fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN], String> {
    let params = Params::new(M_COST, T_COST, P_COST, Some(KEY_LEN))
        .map_err(|e| format!("argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("argon2: {e}"))?;
    Ok(key)
}

pub fn encrypt_payload(plaintext: &str, password: &str) -> Result<EncryptedWallet, String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| format!("rng salt: {e}"))?;
    getrandom::fill(&mut nonce).map_err(|e| format!("rng nonce: {e}"))?;

    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| format!("cipher init: {e}"))?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|e| format!("encrypt: {e}"))?;

    Ok(EncryptedWallet {
        version: 1,
        kdf: "argon2id".into(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        cipher: "xchacha20poly1305".into(),
        payload: hex::encode(ciphertext),
    })
}

pub fn decrypt_payload(enc: &EncryptedWallet, password: &str) -> Result<String, String> {
    if enc.version != 1 || enc.cipher != "xchacha20poly1305" {
        return Err("неподдерживаемый формат кошелька".into());
    }
    let salt = hex::decode(&enc.salt).map_err(|e| format!("salt hex: {e}"))?;
    let nonce = hex::decode(&enc.nonce).map_err(|e| format!("nonce hex: {e}"))?;
    let data = hex::decode(&enc.payload).map_err(|e| format!("payload hex: {e}"))?;

    if salt.len() != SALT_LEN || nonce.len() != NONCE_LEN {
        return Err("неверная длина salt/nonce".into());
    }

    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| format!("cipher init: {e}"))?;
    let plain = cipher
        .decrypt(XNonce::from_slice(&nonce), data.as_slice())
        .map_err(|_| "неверный пароль или повреждён файл кошелька".to_string())?;

    String::from_utf8(plain).map_err(|e| format!("utf8: {e}"))
}

pub fn save_encrypted(path: &str, plaintext: &str, password: &str) -> Result<(), String> {
    let enc = encrypt_payload(plaintext, password)?;
    let text = serde_json::to_string_pretty(&enc).map_err(|e| e.to_string())?;

    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("не удалось открыть {path}: {e}"))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load_encrypted(path: &str, password: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("читать {path}: {e}"))?;
    let enc: EncryptedWallet = serde_json::from_str(&text).map_err(|e| format!("json: {e}"))?;
    decrypt_payload(&enc, password)
}

pub fn ask_password() -> Result<String, String> {
    rpassword::prompt_password("Пароль кошелька: ").map_err(|e| e.to_string())
}
