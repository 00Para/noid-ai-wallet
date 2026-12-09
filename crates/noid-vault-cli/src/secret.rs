//! Post-quantum wallet keys and Argon2id + XChaCha20-Poly1305 secret sealing.
//!
//! - Every secret at rest uses Argon2id (`v0x13`) + XChaCha20-Poly1305 with explicit
//!   domain-separated AAD (`"no1d-ai-wallet:v1:<label>"`), random 16-byte salt, and random 24-byte XNonce.
//! - Production builds enforce full Argon2id memory/time parameters (`64 MiB`, `t=3`, `p=1`).
//!   `fast_for_tests()` is compiled ONLY under `#[cfg(feature = "dev")]`.
//! - All secret buffers implement `Zeroize` / `Zeroizing` and never implement `Display` or leaky `Debug`.

use std::fmt;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use noid_poseidon2b::primitives::Address;
use noid_vault_core::{addr, addr_derived, derive_bytes};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::fs_hardening::{
    read_regular_file_bounded, validate_canonical_lower_hex, validate_canonical_lower_hex_var,
    write_atomic_0600, MAX_SECRET_FILE_BYTES,
};

pub const WALLET_FILE_SCHEMA: &str = "no1d-ai-wallet-key-v1";
pub const SEALED_BLOB_VERSION: u32 = 1;
pub const MIN_PASSPHRASE_BYTES: usize = 8;

/// Production Argon2id defaults: 64 MiB, 3 iterations, 1 lane.
pub const PROD_ARGON2_M_KIB: u32 = 65_536;
pub const PROD_ARGON2_T_COST: u32 = 3;
pub const PROD_ARGON2_P_COST: u32 = 1;

/// Upper bounds on KDF parameters parsed from untrusted files to prevent OOM/DoS.
const MAX_ARGON2_M_KIB: u32 = 512 * 1024;
const MAX_ARGON2_T_COST: u32 = 16;
const MAX_ARGON2_P_COST: u32 = 8;

/// 32-byte raw Parano1d secret (zeroized on drop, never printed).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret([u8; 32]);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Secret {
    pub fn generate() -> Result<Self, String> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|e| format!("OS CSPRNG error: {e}"))?;
        if bytes.iter().all(|&b| b == 0) {
            return Err("OS CSPRNG returned all-zero secret".to_string());
        }
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, String> {
        if bytes.iter().all(|&b| b == 0) {
            return Err("refusing all-zero secret".to_string());
        }
        Ok(Self(bytes))
    }

    pub fn from_hex(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let bytes = Zeroizing::new(validate_canonical_lower_hex("secret_hex", trimmed, 32)?);
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&bytes);
        Self::from_bytes(*arr)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Stock-compatible Parano1d wallet key (`m` -> `Derive(m, 0)` -> `Addr(Derive(m, 0))`).
pub struct WalletKey {
    master: Secret,
}

impl fmt::Debug for WalletKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WalletKey(<redacted>)")
    }
}

impl WalletKey {
    pub fn generate() -> Result<Self, String> {
        Ok(Self {
            master: Secret::generate()?,
        })
    }

    pub fn from_master(master: Secret) -> Self {
        Self { master }
    }

    pub fn master(&self) -> &Secret {
        &self.master
    }

    /// Stock wallet spend secret `Derive(m, 0)` (zeroized on drop).
    pub fn spend_secret(&self) -> Zeroizing<[u8; 32]> {
        derive_bytes(self.master.as_bytes(), 0)
    }

    /// Stock wallet address `Addr(Derive(m, 0))`.
    pub fn address(&self) -> Address {
        addr_derived(self.master.as_bytes(), 0)
    }

    /// Raw (un-derived) address `Addr(m)` — only used for legacy raw-key compatibility checks.
    pub fn raw_address(&self) -> Address {
        addr(*self.master.as_bytes())
    }
}

/// Passphrase wrapper that zeroizes on drop and never leaks in Debug.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Passphrase(String);

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<redacted>)")
    }
}

impl Passphrase {
    pub fn new(raw: String) -> Result<Self, String> {
        if raw.len() < MIN_PASSPHRASE_BYTES {
            return Err(format!(
                "passphrase must be at least {MIN_PASSPHRASE_BYTES} characters"
            ));
        }
        Ok(Self(raw))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub fn production() -> Self {
        Self {
            m_kib: PROD_ARGON2_M_KIB,
            t_cost: PROD_ARGON2_T_COST,
            p_cost: PROD_ARGON2_P_COST,
        }
    }

    #[cfg(any(test, feature = "dev"))]
    pub fn fast_for_tests() -> Self {
        Self {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self, allow_fast_kdf: bool) -> Result<(), String> {
        if self.m_kib == 0
            || self.t_cost == 0
            || self.p_cost == 0
            || self.m_kib > MAX_ARGON2_M_KIB
            || self.t_cost > MAX_ARGON2_T_COST
            || self.p_cost > MAX_ARGON2_P_COST
        {
            return Err("invalid Argon2id KDF parameters".to_string());
        }
        if !allow_fast_kdf
            && (self.m_kib < PROD_ARGON2_M_KIB || self.t_cost < PROD_ARGON2_T_COST)
        {
            return Err("Argon2id KDF parameters are below production minimum".to_string());
        }
        Ok(())
    }
}

/// Authenticated encrypted envelope (`Argon2id` + `XChaCha20-Poly1305`) with domain-separated AAD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedBlob {
    pub v: u32,
    pub kdf: String,
    pub aead: String,
    pub label: String,
    pub kdf_params: KdfParams,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

fn domain_aad(label: &str, kdf_params: &KdfParams, salt: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + label.len());
    aad.extend_from_slice(b"no1d-ai-wallet:v1\0");
    aad.extend_from_slice(label.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&kdf_params.m_kib.to_le_bytes());
    aad.extend_from_slice(&kdf_params.t_cost.to_le_bytes());
    aad.extend_from_slice(&kdf_params.p_cost.to_le_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn derive_aead_key(
    passphrase: &Passphrase,
    salt: &[u8; 16],
    kdf_params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(kdf_params.m_kib, kdf_params.t_cost, kdf_params.p_cost, Some(32))
        .map_err(|e| format!("Argon2id params error: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

pub fn seal_bytes(
    label: &str,
    plaintext: &[u8],
    passphrase: &Passphrase,
    kdf_params: KdfParams,
) -> Result<SealedBlob, String> {
    if label.is_empty() || label.len() > 96 || label.bytes().any(|b| b == 0 || b < 0x20 || b > 0x7e) {
        return Err("invalid sealed blob label".to_string());
    }
    #[cfg(any(test, feature = "dev"))]
    let allow_fast = true;
    #[cfg(not(any(test, feature = "dev")))]
    let allow_fast = false;
    kdf_params.validate(allow_fast)?;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut salt).map_err(|e| format!("getrandom salt: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| format!("getrandom nonce: {e}"))?;

    let key = derive_aead_key(passphrase, &salt, &kdf_params)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key));
    let aad = domain_aad(label, &kdf_params, &salt);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "XChaCha20-Poly1305 encryption failed".to_string())?;

    Ok(SealedBlob {
        v: SEALED_BLOB_VERSION,
        kdf: "argon2id-v19".to_string(),
        aead: "xchacha20-poly1305".to_string(),
        label: label.to_string(),
        kdf_params,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ct),
    })
}

pub fn open_bytes(
    blob: &SealedBlob,
    expected_label: &str,
    passphrase: &Passphrase,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.v != SEALED_BLOB_VERSION
        || blob.kdf != "argon2id-v19"
        || blob.aead != "xchacha20-poly1305"
    {
        return Err("unsupported sealed envelope version or cipher".to_string());
    }
    if blob.label != expected_label {
        return Err("sealed envelope label mismatch".to_string());
    }
    #[cfg(any(test, feature = "dev"))]
    let allow_fast = true;
    #[cfg(not(any(test, feature = "dev")))]
    let allow_fast = false;
    blob.kdf_params.validate(allow_fast)?;

    let salt_vec = validate_canonical_lower_hex("salt_hex", &blob.salt_hex, 16)?;
    let nonce_vec = validate_canonical_lower_hex("nonce_hex", &blob.nonce_hex, 24)?;
    let ct_vec = validate_canonical_lower_hex_var(
        "ciphertext_hex",
        &blob.ciphertext_hex,
        16,
        4 * 1024 * 1024,
    )?;

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);
    let key = derive_aead_key(passphrase, &salt, &blob.kdf_params)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key));
    let aad = domain_aad(expected_label, &blob.kdf_params, &salt);
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct_vec,
                aad: &aad,
            },
        )
        .map_err(|_| "decryption failed (wrong passphrase or tampered file)".to_string())?;
    Ok(Zeroizing::new(pt))
}

/// Sealed Parano1d wallet key file (`0600` on disk, Argon2id + XChaCha20-Poly1305).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletFile {
    pub schema: String,
    pub role: String,
    pub address: String,
    pub sealed_master: SealedBlob,
}

impl WalletFile {
    pub fn seal_key(
        role: &str,
        key: &WalletKey,
        passphrase: &Passphrase,
        kdf_params: KdfParams,
    ) -> Result<Self, String> {
        if !matches!(role, "spending" | "recovery" | "funding") {
            return Err(format!("invalid wallet role {role:?}"));
        }
        let label = format!("wallet-master:{role}");
        let sealed_master = seal_bytes(&label, key.master().as_bytes(), passphrase, kdf_params)?;
        Ok(Self {
            schema: WALLET_FILE_SCHEMA.to_string(),
            role: role.to_string(),
            address: key.address().to_bech32(),
            sealed_master,
        })
    }

    pub fn save_new(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize wallet file: {e}"))?;
        write_atomic_0600(path, &json, true)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_SECRET_FILE_BYTES, true)?;
        let wf: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse wallet file {}: {e}", path.display()))?;
        if wf.schema != WALLET_FILE_SCHEMA {
            return Err(format!("unsupported wallet schema {}", wf.schema));
        }
        if !matches!(wf.role.as_str(), "spending" | "recovery" | "funding") {
            return Err(format!("invalid wallet role {}", wf.role));
        }
        Ok(wf)
    }

    pub fn unlock(&self, passphrase: &Passphrase) -> Result<WalletKey, String> {
        let label = format!("wallet-master:{}", self.role);
        let pt = open_bytes(&self.sealed_master, &label, passphrase)?;
        if pt.len() != 32 {
            return Err("decrypted wallet master secret has invalid length".to_string());
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&pt);
        let key = WalletKey::from_master(Secret::from_bytes(*arr)?);
        if key.address().to_bech32() != self.address {
            return Err("decrypted wallet key does not match recorded address".to_string());
        }
        Ok(key)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_tamper_detection() {
        let pass = Passphrase::new("correct-horse-battery-staple".into()).unwrap();
        let wrong = Passphrase::new("wrong-horse-battery-staple".into()).unwrap();
        let blob = seal_bytes("test-label", b"hello-noid", &pass, KdfParams::fast_for_tests()).unwrap();

        let pt = open_bytes(&blob, "test-label", &pass).unwrap();
        assert_eq!(&*pt, b"hello-noid");

        // Wrong passphrase
        assert!(open_bytes(&blob, "test-label", &wrong).is_err());
        // Wrong AAD label
        assert!(open_bytes(&blob, "other-label", &pass).is_err());
        // Tampered ciphertext
        let mut bad = blob.clone();
        bad.ciphertext_hex = format!("ff{}", &bad.ciphertext_hex[2..]);
        assert!(open_bytes(&bad, "test-label", &pass).is_err());
    }

    #[test]
    fn wallet_file_roundtrip_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spending.wallet.json");
        let pass = Passphrase::new("agent-spending-passphrase-1".into()).unwrap();
        let key = WalletKey::generate().unwrap();
        let expected_addr = key.address().to_bech32();

        let wf = WalletFile::seal_key("spending", &key, &pass, KdfParams::fast_for_tests()).unwrap();
        wf.save_new(&path).unwrap();

        let loaded = WalletFile::load(&path).unwrap();
        assert_eq!(loaded.address, expected_addr);
        let unlocked = loaded.unlock(&pass).unwrap();
        assert_eq!(unlocked.address().to_bech32(), expected_addr);
    }
}
