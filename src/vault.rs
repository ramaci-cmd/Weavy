//! Local at-rest encryption (`AES-256-GCM`) for `session.db` and media cache files.
//!
//! Uses `ring::aead::AES_256_GCM` and the OS keyring (`keyring-core` + platform store),
//! both already present in `Cargo.toml`, adding zero new dependencies.

use std::borrow::Cow;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail, ensure};
use keyring_core::api::CredentialStoreApi;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"ZENC";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + NONCE_LEN;
const MEDIA_AAD: &[u8] = b"zapfast-media-cache-v1";

static ACTIVE_KEYS: OnceLock<Mutex<Vec<Zeroizing<[u8; KEY_LEN]>>>> = OnceLock::new();
static MEDIA_CACHE_ENCRYPTION: AtomicBool = AtomicBool::new(true);
static SESSION_ENCRYPTION: AtomicBool = AtomicBool::new(true);

pub fn set_media_cache_encryption(enabled: bool) {
    MEDIA_CACHE_ENCRYPTION.store(enabled, Ordering::Relaxed);
}

pub fn media_cache_encryption_enabled() -> bool {
    MEDIA_CACHE_ENCRYPTION.load(Ordering::Relaxed)
}

pub fn set_session_encryption(enabled: bool) {
    SESSION_ENCRYPTION.store(enabled, Ordering::Relaxed);
}

pub fn session_encryption_enabled() -> bool {
    SESSION_ENCRYPTION.load(Ordering::Relaxed)
}

pub fn primary_active_key() -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let guard = active_keys().lock().unwrap_or_else(|p| p.into_inner());
    guard.first().cloned()
}

fn active_keys() -> &'static Mutex<Vec<Zeroizing<[u8; KEY_LEN]>>> {
    ACTIVE_KEYS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Registers an account vault key in memory for transparent RAM-only decryption.
pub fn register_active_key(key: Zeroizing<[u8; KEY_LEN]>) {
    let mut guard = active_keys().lock().unwrap_or_else(|p| p.into_inner());
    if !guard
        .iter()
        .any(|existing| existing.as_ref() == key.as_ref())
    {
        guard.push(key);
    }
}

/// Clears all cached vault keys from memory (e.g., on shutdown).
pub fn clear_active_keys() {
    let mut guard = active_keys().lock().unwrap_or_else(|p| p.into_inner());
    guard.clear();
}

/// Checks if a byte buffer begins with the `ZENC` encrypted vault magic header.
pub fn is_encrypted_blob(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_LEN + 16 && &bytes[..4] == MAGIC && bytes[4] == VERSION
}

pub fn is_encrypted_file(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 5];
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    &head[..4] == MAGIC && head[4] == VERSION
}

fn platform_store() -> Result<std::sync::Arc<dyn CredentialStoreApi>> {
    #[cfg(target_os = "linux")]
    let store = zbus_secret_service_keyring_store::Store::new();
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new();
    #[cfg(windows)]
    let store = windows_native_keyring_store::Store::new();
    store
        .map_err(|e| anyhow::anyhow!("OS keyring error: {e}"))
        .map(|s| s as std::sync::Arc<dyn CredentialStoreApi>)
}

fn vault_identity(account_dir: &Path) -> Result<String> {
    let canon = account_dir
        .canonicalize()
        .unwrap_or_else(|_| account_dir.to_path_buf());
    let digest = Sha256::digest(canon.as_os_str().as_encoded_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("vault-{hex}"))
}

/// Loads or generates the 256-bit vault key for `account_dir` from the OS keyring.
pub fn key_for_dir(account_dir: &Path) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    fs::create_dir_all(account_dir)?;
    let store = platform_store()?;
    let id = vault_identity(account_dir)?;
    let entry = store
        .build("rocks.zapfast.ZapFast", &id, None)
        .map_err(|e| anyhow::anyhow!("keyring entry error: {e}"))?;

    match entry.get_secret() {
        Ok(secret) => {
            let secret = Zeroizing::new(secret);
            ensure!(
                secret.len() == KEY_LEN,
                "invalid vault key length in keyring"
            );
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(&secret);
            Ok(key)
        }
        Err(keyring_core::Error::NoEntry) => {
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            SystemRandom::new()
                .fill(&mut *key)
                .map_err(|_| anyhow::anyhow!("RNG failure generating vault key"))?;
            entry
                .set_secret(key.as_ref())
                .map_err(|e| anyhow::anyhow!("failed to store vault key in OS keyring: {e}"))?;
            Ok(key)
        }
        Err(e) => Err(anyhow::anyhow!(
            "failed to read vault key from OS keyring: {e}"
        )),
    }
}

pub fn encrypt_bytes(key: &[u8; KEY_LEN], context_aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let aead = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("RNG failure generating nonce"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = Vec::with_capacity(HEADER_LEN + plaintext.len() + 16);
    in_out.extend_from_slice(MAGIC);
    in_out.push(VERSION);
    in_out.extend_from_slice(&nonce_bytes);
    in_out.extend_from_slice(plaintext);

    let tag = aead
        .seal_in_place_separate_tag(nonce, Aad::from(context_aad), &mut in_out[HEADER_LEN..])
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed"))?;
    in_out.extend_from_slice(tag.as_ref());
    Ok(in_out)
}

pub fn decrypt_bytes(key: &[u8; KEY_LEN], context_aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if !is_encrypted_blob(blob) {
        bail!("not a valid ZENC v1 encrypted blob");
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let aead = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[5..HEADER_LEN]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buf = blob[HEADER_LEN..].to_vec();
    let plaintext = aead
        .open_in_place(nonce, Aad::from(context_aad), &mut buf)
        .map_err(|_| {
            anyhow::anyhow!("AES-256-GCM authentication failed (tampered or wrong key)")
        })?;
    Ok(plaintext.to_vec())
}

/// If `bytes` is a `ZENC` blob, decrypts it in RAM using any registered account vault key.
/// Otherwise returns `bytes` borrowed unchanged.
pub fn maybe_decrypt_media_bytes(bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    if !is_encrypted_blob(bytes) {
        return Ok(Cow::Borrowed(bytes));
    }
    let guard = active_keys().lock().unwrap_or_else(|p| p.into_inner());
    for key in guard.iter() {
        if let Ok(plain) = decrypt_bytes(key, MEDIA_AAD, bytes) {
            return Ok(Cow::Owned(plain));
        }
    }
    bail!("no active vault key could decrypt this media blob")
}

/// Reads a file and transparently decrypts it in memory if it carries the `ZENC` header.
pub fn read_maybe_encrypted(path: &Path) -> std::io::Result<Vec<u8>> {
    let raw = fs::read(path)?;
    if !is_encrypted_blob(&raw) {
        return Ok(raw);
    }
    maybe_decrypt_media_bytes(&raw)
        .map(|cow| cow.into_owned())
        .map_err(std::io::Error::other)
}

/// Encrypts a cache file in place when `MEDIA_AAD` applies.
pub fn seal_media_file_in_place(key: &[u8; KEY_LEN], path: &Path) -> Result<()> {
    if is_encrypted_file(path) {
        return Ok(());
    }
    let plain = Zeroizing::new(fs::read(path)?);
    let enc = encrypt_bytes(key, MEDIA_AAD, &plain)?;
    let tmp = path.with_extension("zenc.tmp");
    fs::write(&tmp, &enc)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Whether a cache file extension is safe to encrypt transparently at rest
/// (decoded in-memory by `bounded_image`, `voice`, etc.).
pub fn is_vault_cache_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg" | "jpeg" | "png" | "ogg" | "opus" | "m4a" | "mp3" | "wav"
    )
}

/// If `path` is an encrypted vault blob, decrypts it to a temporary file for
/// handing off to an external viewer; otherwise returns `path` unchanged.
pub fn materialize_for_external_open(path: &Path) -> std::io::Result<Cow<'_, Path>> {
    if !is_encrypted_file(path) {
        return Ok(Cow::Borrowed(path));
    }
    let plain = read_maybe_encrypted(path)?;
    let dir = std::env::temp_dir().join("wa-enteng-open");
    fs::create_dir_all(&dir)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment");
    let dest = dir.join(file_name);
    fs::write(&dest, &plain)?;
    Ok(Cow::Owned(dest))
}

/// Atomically encrypts `plain_path` to `enc_path` and overwrites+removes `plain_path`.
pub fn seal_file(
    key: &[u8; KEY_LEN],
    context_aad: &[u8],
    plain_path: &Path,
    enc_path: &Path,
) -> Result<()> {
    let plaintext = Zeroizing::new(
        fs::read(plain_path).with_context(|| format!("reading {}", plain_path.display()))?,
    );
    let encrypted = encrypt_bytes(key, context_aad, &plaintext)?;
    let tmp_path = enc_path.with_extension("enc.tmp");
    fs::write(&tmp_path, &encrypted)?;
    if enc_path.exists() {
        let _ = fs::remove_file(enc_path);
    }
    fs::rename(&tmp_path, enc_path)?;
    secure_delete(plain_path);
    Ok(())
}

/// Atomically decrypts `enc_path` to `plain_path`.
pub fn unseal_file(
    key: &[u8; KEY_LEN],
    context_aad: &[u8],
    enc_path: &Path,
    plain_path: &Path,
) -> Result<()> {
    let blob = fs::read(enc_path).with_context(|| format!("reading {}", enc_path.display()))?;
    let plaintext = Zeroizing::new(decrypt_bytes(key, context_aad, &blob)?);
    let tmp_path = plain_path.with_extension("db.tmp");
    fs::write(&tmp_path, &*plaintext)?;
    if plain_path.exists() {
        let _ = fs::remove_file(plain_path);
    }
    fs::rename(&tmp_path, plain_path)?;
    Ok(())
}

/// Overwrites a file with zeros before deleting it to reduce plaintext remnants on disk.
pub fn secure_delete(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if len > 0
            && let Ok(mut file) = fs::OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len.min(64 * 1024)];
            let mut rem = len;
            while rem > 0 {
                let chunk = rem.min(zeros.len());
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                rem -= chunk;
            }
            let _ = file.flush();
        }
    }
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper_detection() {
        let key = [0x42u8; KEY_LEN];
        let aad = b"session.db";
        let msg = b"secret whatsapp signal keys";

        let blob = encrypt_bytes(&key, aad, msg).expect("encrypt");
        assert!(is_encrypted_blob(&blob));
        assert_ne!(&blob[HEADER_LEN..], msg);

        let dec = decrypt_bytes(&key, aad, &blob).expect("decrypt");
        assert_eq!(dec, msg);

        assert!(decrypt_bytes(&key, b"other.db", &blob).is_err());

        let mut tampered = blob.clone();
        tampered[HEADER_LEN] ^= 0xFF;
        assert!(decrypt_bytes(&key, aad, &tampered).is_err());
    }

    #[test]
    fn seal_and_unseal_file_roundtrip() {
        let dir = std::env::temp_dir().join("wa_enteng_vault_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let plain = dir.join("session.db");
        let enc = dir.join("session.db.enc");
        fs::write(&plain, b"sqlite-secret-payload").expect("write");

        let key = [0x11u8; KEY_LEN];
        seal_file(&key, b"session.db", &plain, &enc).expect("seal");
        assert!(!plain.exists());
        assert!(enc.exists());
        assert!(is_encrypted_file(&enc));

        unseal_file(&key, b"session.db", &enc, &plain).expect("unseal");
        assert_eq!(fs::read(&plain).expect("read"), b"sqlite-secret-payload");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_vault_roundtrip_in_memory() {
        let key = Zeroizing::new([0x77u8; KEY_LEN]);
        register_active_key(key.clone());

        let plain = b"fake-jpeg-bytes";
        let enc = encrypt_bytes(&key, MEDIA_AAD, plain).expect("encrypt media");
        let dec = maybe_decrypt_media_bytes(&enc).expect("decrypt media");
        assert_eq!(dec.as_ref(), plain);

        let passthrough = maybe_decrypt_media_bytes(plain).expect("passthrough");
        assert_eq!(passthrough.as_ref(), plain);
    }
}
