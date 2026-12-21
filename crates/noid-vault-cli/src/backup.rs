//! Encrypted `.no1dbackup` archive (`Argon2id` + `XChaCha20-Poly1305`) for silent mandatory safety.
//!
//! Solves Parano1d's 42-block pruning hazard automatically:
//! - Bundles the vault state (`vault.json` containing both 699-byte initial & current openings
//!   and verifiable receipts), append-only successor log (`vault.successors.jsonl`), host policy
//!   (`policy.json`), and audit log (`audit.jsonl`).
//! - Canonical outer envelope carries a `sha256` integrity digest over canonical sealed JSON and
//!   domain-separated AAD (`"backup-v1:<vault_id>"`).
//! - Strictly allowlists filenames (zero path traversal) and validates every 699-byte `ObjectOpening`
//!   during both `pack_backup` and `verify_backup` / `restore_backup`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::contracts::{EscrowState, SubscriptionState};
use crate::fs_hardening::{
    read_regular_file_bounded, read_regular_file_tail_bounded, system_now_unix, write_atomic_0600,
};
use crate::policy::HostPolicy;
use crate::secret::{
    open_bytes, seal_bytes, sha256_hex, KdfParams, Passphrase, SealedBlob,
};
use crate::store::{
    audit_log_path, decode_vault_opening, opening_bytes, policy_path_for, successor_log_path,
    validate_vault_id, verify_successor_log_intact, AgentVaultState, SuccessorLogEntry,
    SUCCESSOR_LOG_SCHEMA,
};

pub const BACKUP_OUTER_VERSION: u32 = 1;
pub const BACKUP_INNER_VERSION: u32 = 1;
pub const BACKUP_INNER_KIND: &str = "no1d-agent-vault-backup";
pub const MAX_BACKUP_OUTER_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BACKUP_PLAIN_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BACKUP_AUDIT_TAIL_BYTES: usize = 256 * 1024;
pub const MAX_BACKUP_SUCCESSOR_TAIL_BYTES: usize = 256 * 1024;
pub const MAX_BACKUP_VAULT_HISTORY: usize = 32;

const ALLOWED_BACKUP_NAMES: [&str; 4] = [
    "vault.json",
    "vault.successors.jsonl",
    "policy.json",
    "audit.jsonl",
];
const MAX_BUNDLED_CONTRACTS: usize = 256;

fn read_jsonl_tail_for_backup(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let (raw, truncated) = read_regular_file_tail_bounded(path, max_bytes, true)?;
    let slice = if truncated {
        match raw.iter().position(|&b| b == b'\n') {
            Some(pos) => &raw[pos + 1..],
            None => &[],
        }
    } else {
        raw.as_slice()
    };
    let text = String::from_utf8_lossy(slice);
    let mut cleaned = Vec::with_capacity(slice.len());
    for line in text.lines() {
        if !line.trim().is_empty() {
            cleaned.extend_from_slice(line.as_bytes());
            cleaned.push(b'\n');
        }
    }
    Ok(cleaned)
}

fn contracts_dir_for_vault(vault_path: &Path, vault_id: &str) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().and_then(|n| n.to_str()) == Some("vaults") {
        parent
            .parent()
            .unwrap_or(parent)
            .join("contracts")
            .join(vault_id)
    } else {
        parent.join("contracts").join(vault_id)
    }
}

fn validate_contract_backup_name(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("contracts/")?;
    if rest.contains('/') || rest.contains('\\') || rest.contains("..") {
        return None;
    }
    if let Some(id) = rest.strip_suffix(".escrow.json") {
        if validate_vault_id(id).is_ok() {
            return Some("escrow");
        }
    } else if let Some(id) = rest.strip_suffix(".sub.json") {
        if validate_vault_id(id).is_ok() {
            return Some("sub");
        }
    }
    None
}

const B64_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let v0 = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let v1 = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err("unexpected base64 padding".to_string());
        }
        if pad2 && !pad3 {
            return Err("invalid base64 padding".to_string());
        }
        let v2 = if pad2 {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?
        };
        let v3 = if pad3 {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?
        };
        out.push((v0 << 2) | (v1 >> 4));
        if !pad2 {
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        } else if (v1 & 0x0f) != 0 {
            return Err("non-canonical base64 padding bits".to_string());
        }
        if !pad3 {
            out.push(((v2 & 0x03) << 6) | v3);
        } else if !pad2 && (v2 & 0x03) != 0 {
            return Err("non-canonical base64 padding bits".to_string());
        }
    }
    Ok(out)
}

fn trim_jsonl_tail_bytes(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    if max_bytes == 0 || raw.is_empty() {
        return Vec::new();
    }
    if raw.len() <= max_bytes {
        return raw.to_vec();
    }
    let start = raw.len() - max_bytes;
    let slice = &raw[start..];
    match slice.iter().position(|&b| b == b'\n') {
        Some(pos) => slice[pos + 1..].to_vec(),
        None => Vec::new(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFileEntry {
    pub name: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64_data: Option<String>,
}

impl BackupFileEntry {
    fn from_raw(name: String, raw: &[u8]) -> Self {
        Self {
            name,
            sha256: sha256_hex(raw),
            hex_data: None,
            b64_data: Some(base64_encode(raw)),
        }
    }

    fn decode_raw(&self) -> Result<Vec<u8>, String> {
        match (&self.b64_data, &self.hex_data) {
            (Some(b64), None) => base64_decode(b64)
                .map_err(|_| format!("backup file {} has invalid base64", self.name)),
            (None, Some(hx)) => {
                hex::decode(hx).map_err(|_| format!("backup file {} has invalid hex", self.name))
            }
            (Some(_), Some(_)) => Err(format!(
                "backup file {} has ambiguous dual encoding",
                self.name
            )),
            (None, None) => Err(format!("backup file {} missing payload data", self.name)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupPlaintext {
    pub v: u32,
    pub kind: String,
    pub made_by: String,
    pub made_at_unix: u64,
    pub seq: u64,
    pub vault_id: String,
    pub initial_root_address: String,
    pub current_root_address: String,
    pub current_opening_sha256: String,
    pub files: Vec<BackupFileEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupOuter {
    pub no1d_ai_wallet_backup: u32,
    pub vault_id: String,
    pub seq: u64,
    pub made_at_unix: u64,
    pub sha256: String,
    pub sealed: SealedBlob,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupSummary {
    pub ok: bool,
    pub backup_path: String,
    pub vault_id: String,
    pub seq: u64,
    pub made_at_unix: u64,
    pub initial_root_address: String,
    pub current_root_address: String,
    pub current_opening_sha256: String,
    pub bundled_files: Vec<String>,
    pub outer_sha256: String,
}

fn canonical_sealed_json(blob: &SealedBlob) -> Result<Vec<u8>, String> {
    serde_json::to_vec(blob).map_err(|e| format!("canonical sealed json: {e}"))
}

fn backup_label(vault_id: &str) -> String {
    format!("backup-v1:{vault_id}")
}

/// Pack and atomically write an encrypted `.no1dbackup` archive for a vault shard.
/// Verifies vault state & successor log integrity before writing (fail-closed).
pub fn pack_backup(
    vault_path: &Path,
    backup_out: &Path,
    passphrase: &Passphrase,
    kdf_params: KdfParams,
) -> Result<BackupSummary, String> {
    let state = AgentVaultState::load(vault_path)?;
    let _succ_entries = verify_successor_log_intact(vault_path)?;

    let mut files = Vec::new();
    // Trim history inside the backup copy ONLY (never mutate on-disk vault.json), compact any
    // legacy full-opening past_roots into 32-char state_hex, and serialize compact JSON so
    // thousands of payments stay well below MAX_BACKUP_PLAIN_BYTES while keeping
    // initial_opening_hex, current_opening_hex, past_roots, pending_tx, and policy 100% intact.
    let mut backup_state = state.clone();
    backup_state.compact_past_roots()?;
    if backup_state.history.len() > MAX_BACKUP_VAULT_HISTORY {
        let overflow = backup_state.history.len() - MAX_BACKUP_VAULT_HISTORY;
        backup_state.history.drain(0..overflow);
        if backup_state.history_base_opening_hex.is_none() {
            backup_state.history_base_opening_hex = Some(backup_state.initial_opening_hex.clone());
        }
    }
    let vault_raw = serde_json::to_vec(&backup_state)
        .map_err(|e| format!("serialize backup vault.json: {e}"))?;
    files.push(BackupFileEntry::from_raw(
        "vault.json".to_string(),
        &vault_raw,
    ));

    let succ_path = successor_log_path(vault_path);
    let mut succ_raw_opt: Option<Vec<u8>> = None;
    if succ_path.exists() {
        // Cap bundled vault.successors.jsonl to trailing complete verified JSONL lines (<= 256 KiB)
        // so hundreds/thousands of payments never exceed MAX_BACKUP_PLAIN_BYTES.
        let raw = read_jsonl_tail_for_backup(&succ_path, MAX_BACKUP_SUCCESSOR_TAIL_BYTES)?;
        files.push(BackupFileEntry::from_raw(
            "vault.successors.jsonl".to_string(),
            &raw,
        ));
        succ_raw_opt = Some(raw);
    }

    let pol_path = policy_path_for(vault_path);
    if pol_path.exists() {
        let _ = HostPolicy::load(&pol_path)?;
        let raw = read_regular_file_bounded(&pol_path, MAX_BACKUP_PLAIN_BYTES, true)?;
        files.push(BackupFileEntry::from_raw(
            "policy.json".to_string(),
            &raw,
        ));
    }

    let aud_path = audit_log_path(vault_path);
    let mut aud_raw_opt: Option<Vec<u8>> = None;
    if aud_path.exists() {
        // M-6: Cap bundled audit.jsonl to trailing complete JSONL lines (<= 256 KiB) so
        // audit log growth can NEVER exceed the 2 MiB backup cap and block payments.
        let raw = read_jsonl_tail_for_backup(&aud_path, MAX_BACKUP_AUDIT_TAIL_BYTES)?;
        files.push(BackupFileEntry::from_raw(
            "audit.jsonl".to_string(),
            &raw,
        ));
        aud_raw_opt = Some(raw);
    }

    // Bundle all active (!closed) 699-byte escrow & subscription openings belonging to this vault
    // so restoring a .no1dbackup prevents 42-block pruning loss on active contracts without letting
    // historical closed contracts accumulate past MAX_BUNDLED_CONTRACTS.
    let cdir = contracts_dir_for_vault(vault_path, &state.vault_id);
    if cdir.is_dir() {
        let mut names: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&cdir)
            .map_err(|e| format!("read contracts dir {}: {e}", cdir.display()))?
        {
            let entry = entry.map_err(|e| format!("read contracts entry: {e}"))?;
            let fname = entry.file_name().to_string_lossy().to_string();
            let bname = format!("contracts/{fname}");
            if validate_contract_backup_name(&bname).is_some() {
                names.push(fname);
            }
        }
        names.sort();
        let mut active_bundled: usize = 0;
        for fname in names {
            let fp = cdir.join(&fname);
            let bname = format!("contracts/{fname}");
            let raw = read_regular_file_bounded(&fp, MAX_BACKUP_PLAIN_BYTES, true)?;
            let is_closed = match validate_contract_backup_name(&bname) {
                Some("escrow") => {
                    let st: EscrowState = serde_json::from_slice(&raw)
                        .map_err(|e| format!("corrupt escrow {fname}: {e}"))?;
                    if st.closed {
                        true
                    } else {
                        st.validate()?;
                        false
                    }
                }
                Some("sub") => {
                    let st: SubscriptionState = serde_json::from_slice(&raw)
                        .map_err(|e| format!("corrupt subscription {fname}: {e}"))?;
                    if st.closed {
                        true
                    } else {
                        st.validate()?;
                        false
                    }
                }
                _ => continue,
            };
            if is_closed {
                continue;
            }
            active_bundled += 1;
            // M-7: NEVER silently omit active contracts past the cap — fail loudly instead!
            if active_bundled > MAX_BUNDLED_CONTRACTS {
                return Err(format!(
                    "contracts directory {} has more than {MAX_BUNDLED_CONTRACTS} active contract files, exceeding backup limit of {MAX_BUNDLED_CONTRACTS} (refusing silent omission)",
                    cdir.display(),
                ));
            }
            files.push(BackupFileEntry::from_raw(bname, &raw));
        }
    }

    let current_op = state.current_opening()?;
    let current_opening_sha256 = sha256_hex(&opening_bytes(&current_op)?);
    let now = system_now_unix();
    let seq = state.backup_seq.saturating_add(1);

    let mut plain = BackupPlaintext {
        v: BACKUP_INNER_VERSION,
        kind: BACKUP_INNER_KIND.to_string(),
        made_by: format!("noid-vault-cli/{}", env!("CARGO_PKG_VERSION")),
        made_at_unix: now,
        seq,
        vault_id: state.vault_id.clone(),
        initial_root_address: state.initial_root_address.clone(),
        current_root_address: state.current_root_address.clone(),
        current_opening_sha256: current_opening_sha256.clone(),
        files: files.clone(),
    };
    let mut plain_bytes = serde_json::to_vec(&plain).map_err(|e| format!("serialize backup: {e}"))?;

    // Adaptive space reclamation when approaching MAX_BACKUP_PLAIN_BYTES: shrink non-essential
    // audit & successor log tails and vault receipt history in strict priority order without ever
    // touching openings, past_roots, pending_tx, policy.json, or active contracts.
    if plain_bytes.len() > MAX_BACKUP_PLAIN_BYTES {
        let replace_entry = |list: &mut Vec<BackupFileEntry>, name: &str, raw: &[u8]| {
            if let Some(slot) = list.iter_mut().find(|e| e.name == name) {
                *slot = BackupFileEntry::from_raw(name.to_string(), raw);
            }
        };
        for cap in [64 * 1024usize, 16 * 1024, 0] {
            if plain_bytes.len() <= MAX_BACKUP_PLAIN_BYTES {
                break;
            }
            if let Some(ref aud_raw) = aud_raw_opt {
                let shrunk = trim_jsonl_tail_bytes(aud_raw, cap);
                replace_entry(&mut plain.files, "audit.jsonl", &shrunk);
                plain_bytes =
                    serde_json::to_vec(&plain).map_err(|e| format!("serialize backup: {e}"))?;
            }
        }
        for cap in [64 * 1024usize, 16 * 1024, 0] {
            if plain_bytes.len() <= MAX_BACKUP_PLAIN_BYTES {
                break;
            }
            if let Some(ref succ_raw) = succ_raw_opt {
                let shrunk = trim_jsonl_tail_bytes(succ_raw, cap);
                replace_entry(&mut plain.files, "vault.successors.jsonl", &shrunk);
                plain_bytes =
                    serde_json::to_vec(&plain).map_err(|e| format!("serialize backup: {e}"))?;
            }
        }
        for keep_hist in [8usize, 0] {
            if plain_bytes.len() <= MAX_BACKUP_PLAIN_BYTES {
                break;
            }
            if backup_state.history.len() > keep_hist {
                let overflow = backup_state.history.len() - keep_hist;
                backup_state.history.drain(0..overflow);
                if backup_state.history_base_opening_hex.is_none() {
                    backup_state.history_base_opening_hex =
                        Some(backup_state.initial_opening_hex.clone());
                }
                let shrunk_vault = serde_json::to_vec(&backup_state)
                    .map_err(|e| format!("serialize backup vault.json: {e}"))?;
                replace_entry(&mut plain.files, "vault.json", &shrunk_vault);
                plain_bytes =
                    serde_json::to_vec(&plain).map_err(|e| format!("serialize backup: {e}"))?;
            }
        }
        files = plain.files.clone();
    }

    if plain_bytes.len() > MAX_BACKUP_PLAIN_BYTES {
        return Err(format!(
            "backup plaintext {} exceeds {} byte cap",
            plain_bytes.len(),
            MAX_BACKUP_PLAIN_BYTES
        ));
    }

    let label = backup_label(&state.vault_id);
    let sealed = seal_bytes(&label, &plain_bytes, passphrase, kdf_params)?;
    let sealed_canon = canonical_sealed_json(&sealed)?;
    let outer_sha256 = sha256_hex(&sealed_canon);

    let outer = BackupOuter {
        no1d_ai_wallet_backup: BACKUP_OUTER_VERSION,
        vault_id: state.vault_id.clone(),
        seq,
        made_at_unix: now,
        sha256: outer_sha256.clone(),
        sealed,
    };
    let outer_bytes =
        serde_json::to_vec_pretty(&outer).map_err(|e| format!("serialize outer backup: {e}"))?;
    if outer_bytes.len() > MAX_BACKUP_OUTER_BYTES {
        return Err("outer .no1dbackup exceeds 4 MiB limit".to_string());
    }

    write_atomic_0600(backup_out, &outer_bytes, false)?;

    // Self-verify roundtrip immediately so we fail closed if disk write was corrupt.
    let _verified = open_and_validate_backup(backup_out, passphrase)?;

    Ok(BackupSummary {
        ok: true,
        backup_path: backup_out.display().to_string(),
        vault_id: state.vault_id,
        seq,
        made_at_unix: now,
        initial_root_address: state.initial_root_address,
        current_root_address: state.current_root_address,
        current_opening_sha256,
        bundled_files: files.into_iter().map(|f| f.name).collect(),
        outer_sha256,
    })
}

/// Open, decrypt, and cryptographically verify a `.no1dbackup` archive (including every bundled
/// 699-byte `ObjectOpening` and file SHA-256).
pub fn open_and_validate_backup(
    backup_path: &Path,
    passphrase: &Passphrase,
) -> Result<(BackupOuter, BackupPlaintext), String> {
    // Backups may be copied from USB/cloud where permissions aren't 0600, so allow readable regular files.
    let outer_bytes = read_regular_file_bounded(backup_path, MAX_BACKUP_OUTER_BYTES, false)?;
    let outer: BackupOuter = serde_json::from_slice(&outer_bytes)
        .map_err(|e| format!("parse .no1dbackup {}: {e}", backup_path.display()))?;
    if outer.no1d_ai_wallet_backup != BACKUP_OUTER_VERSION {
        return Err(format!(
            "unsupported .no1dbackup version {}",
            outer.no1d_ai_wallet_backup
        ));
    }
    validate_vault_id(&outer.vault_id)?;
    let expected_sha = sha256_hex(&canonical_sealed_json(&outer.sealed)?);
    if expected_sha != outer.sha256 {
        return Err("backup outer sha256 integrity check failed".to_string());
    }

    let label = backup_label(&outer.vault_id);
    let plain_bytes = open_bytes(&outer.sealed, &label, passphrase)?;
    if plain_bytes.len() > MAX_BACKUP_PLAIN_BYTES {
        return Err("decrypted backup exceeds size limit".to_string());
    }
    let plain: BackupPlaintext = serde_json::from_slice(&plain_bytes)
        .map_err(|e| format!("parse backup inner payload: {e}"))?;
    if plain.v != BACKUP_INNER_VERSION || plain.kind != BACKUP_INNER_KIND {
        return Err("unsupported backup inner payload version/kind".to_string());
    }
    if plain.vault_id != outer.vault_id
        || plain.seq != outer.seq
        || plain.made_at_unix != outer.made_at_unix
    {
        return Err("backup outer/inner vault_id, seq, or timestamp mismatch".to_string());
    }

    let mut seen = HashSet::new();
    let mut vault_state_opt: Option<AgentVaultState> = None;
    let mut parsed_successors: Vec<SuccessorLogEntry> = Vec::new();

    for entry in &plain.files {
        let contract_kind = validate_contract_backup_name(&entry.name);
        if !ALLOWED_BACKUP_NAMES.contains(&entry.name.as_str()) && contract_kind.is_none() {
            return Err(format!("disallowed filename in backup: {:?}", entry.name));
        }
        if !seen.insert(entry.name.clone()) {
            return Err(format!("duplicate filename in backup: {}", entry.name));
        }
        let raw = entry.decode_raw()?;
        if sha256_hex(&raw) != entry.sha256 {
            return Err(format!("backup file {} sha256 mismatch", entry.name));
        }
        match entry.name.as_str() {
            "vault.json" => {
                let st: AgentVaultState = serde_json::from_slice(&raw)
                    .map_err(|e| format!("corrupt vault.json in backup: {e}"))?;
                st.validate()?;
                if st.vault_id != plain.vault_id
                    || st.initial_root_address != plain.initial_root_address
                    || st.current_root_address != plain.current_root_address
                {
                    return Err("backup vault.json metadata mismatch".to_string());
                }
                let op_sha = sha256_hex(&opening_bytes(&st.current_opening()?)?);
                if op_sha != plain.current_opening_sha256 {
                    return Err("backup current_opening_sha256 mismatch".to_string());
                }
                vault_state_opt = Some(st);
            }
            "vault.successors.jsonl" => {
                if !raw.is_empty() {
                    if *raw.last().unwrap_or(&0) != b'\n' {
                        return Err("backup successor log has torn trailing line".to_string());
                    }
                    let txt = String::from_utf8(raw)
                        .map_err(|_| "backup successor log invalid UTF-8".to_string())?;
                    for line in txt.lines() {
                        let e: SuccessorLogEntry = serde_json::from_str(line)
                            .map_err(|err| format!("backup successor log invalid entry: {err}"))?;
                        if e.schema != SUCCESSOR_LOG_SCHEMA {
                            return Err("backup successor log schema mismatch".to_string());
                        }
                        let op = decode_vault_opening("backup.successor", &e.next_opening_hex)?;
                        if op.root().to_bech32() != e.next_root_address
                            || sha256_hex(&opening_bytes(&op)?) != e.opening_sha256
                        {
                            return Err("backup successor entry opening mismatch".to_string());
                        }
                        parsed_successors.push(e);
                    }
                }
            }
            "policy.json" => {
                let mut pol: HostPolicy = serde_json::from_slice(&raw)
                    .map_err(|e| format!("corrupt policy.json in backup: {e}"))?;
                pol.validate_and_normalize()?;
            }
            "audit.jsonl" => {
                let _ = String::from_utf8(raw)
                    .map_err(|_| "backup audit.jsonl invalid UTF-8".to_string())?;
            }
            _ => match contract_kind {
                Some("escrow") => {
                    let st: EscrowState = serde_json::from_slice(&raw)
                        .map_err(|e| format!("corrupt {} in backup: {e}", entry.name))?;
                    st.validate()?;
                }
                Some("sub") => {
                    let st: SubscriptionState = serde_json::from_slice(&raw)
                        .map_err(|e| format!("corrupt {} in backup: {e}", entry.name))?;
                    st.validate()?;
                }
                _ => return Err(format!("disallowed filename in backup: {:?}", entry.name)),
            },
        }
    }

    let vault_state = vault_state_opt
        .ok_or_else(|| "backup is missing required vault.json".to_string())?;

    // Cross-link every bundled successor entry against vault.json's vault_id & consensus policy.
    let initial_op = decode_vault_opening("backup.initial_opening", &vault_state.initial_opening_hex)?;
    for se in &parsed_successors {
        if se.vault_id != vault_state.vault_id {
            return Err("backup successor entry vault_id does not match vault.json".to_string());
        }
        let sop = decode_vault_opening("backup.successor_policy", &se.next_opening_hex)?;
        if sop.program != initial_op.program
            || sop.rules != initial_op.rules
            || sop.claim_authority != initial_op.claim_authority
            || sop.recovery_authority != initial_op.recovery_authority
            || sop.deadline != initial_op.deadline
        {
            return Err("backup successor entry drifted from vault.json consensus policy".to_string());
        }
    }

    Ok((outer, plain))
}

pub fn verify_backup(backup_path: &Path, passphrase: &Passphrase) -> Result<BackupSummary, String> {
    let (outer, plain) = open_and_validate_backup(backup_path, passphrase)?;
    Ok(BackupSummary {
        ok: true,
        backup_path: backup_path.display().to_string(),
        vault_id: plain.vault_id,
        seq: plain.seq,
        made_at_unix: plain.made_at_unix,
        initial_root_address: plain.initial_root_address,
        current_root_address: plain.current_root_address,
        current_opening_sha256: plain.current_opening_sha256,
        bundled_files: plain.files.into_iter().map(|f| f.name).collect(),
        outer_sha256: outer.sha256,
    })
}

/// Restore a verified `.no1dbackup` archive to `target_vault_path` (`0600` atomic writes,
/// refusing to overwrite existing files unless `allow_overwrite` is explicitly true).
pub fn restore_backup(
    backup_path: &Path,
    target_vault_path: &Path,
    passphrase: &Passphrase,
    allow_overwrite: bool,
) -> Result<BackupSummary, String> {
    let (outer, plain) = open_and_validate_backup(backup_path, passphrase)?;
    let no_overwrite = !allow_overwrite;

    // Decode all files into memory first, then write with rollback snapshot on error.
    let mut plan: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::with_capacity(plain.files.len());
    let restore_contracts_dir = contracts_dir_for_vault(target_vault_path, &plain.vault_id);
    for entry in &plain.files {
        let dest = match entry.name.as_str() {
            "vault.json" => target_vault_path.to_path_buf(),
            "vault.successors.jsonl" => successor_log_path(target_vault_path),
            "policy.json" => policy_path_for(target_vault_path),
            "audit.jsonl" => audit_log_path(target_vault_path),
            other => {
                if validate_contract_backup_name(other).is_some() {
                    let fname = other.strip_prefix("contracts/").unwrap();
                    restore_contracts_dir.join(fname)
                } else {
                    return Err(format!("disallowed restore file {other}"));
                }
            }
        };
        if no_overwrite && dest.exists() {
            return Err(format!(
                "refusing to overwrite existing {} during restore",
                dest.display()
            ));
        }
        let raw = entry.decode_raw()?;
        plan.push((dest, raw));
    }

    let mut backups_for_rollback: Vec<(std::path::PathBuf, Option<Vec<u8>>)> = Vec::new();
    for (dest, raw) in plan {
        let prev = if dest.exists() {
            Some(read_regular_file_bounded(&dest, MAX_BACKUP_OUTER_BYTES, true)?)
        } else {
            None
        };
        if let Err(e) = write_atomic_0600(&dest, &raw, no_overwrite) {
            for (old_path, old_data) in backups_for_rollback.into_iter().rev() {
                match old_data {
                    Some(bytes) => {
                        let _ = write_atomic_0600(&old_path, &bytes, false);
                    }
                    None => {
                        let _ = std::fs::remove_file(&old_path);
                    }
                }
            }
            return Err(e);
        }
        backups_for_rollback.push((dest, prev));
    }

    Ok(BackupSummary {
        ok: true,
        backup_path: backup_path.display().to_string(),
        vault_id: plain.vault_id,
        seq: plain.seq,
        made_at_unix: plain.made_at_unix,
        initial_root_address: plain.initial_root_address,
        current_root_address: plain.current_root_address,
        current_opening_sha256: plain.current_opening_sha256,
        bundled_files: plain.files.into_iter().map(|f| f.name).collect(),
        outer_sha256: outer.sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{opening_to_hex, VaultConfig, VAULT_STATE_SCHEMA};
    use noid_vault_core::{
        addr, audit_vault_before_deposit, state_counters, MmVaultParams,
        MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
    };

    #[test]
    fn backup_pack_verify_restore_and_tamper_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("agent-01.vault.json");
        let backup_path = dir.path().join("agent-01.no1dbackup");
        let restored_path = dir.path().join("restored").join("agent-01.vault.json");

        let params = MmVaultParams {
            spending_key: addr([0x11; 32]),
            recovery_key: addr([0x22; 32]),
            payout_recipient: None,
            start_height: 300_000,
            period_blocks: 288,
            budget_micronoid: 50_000_000,
            max_payout_micronoid: 50_000_000,
            min_retained_micronoid: 10_000_000,
            recover_at: 310_000,
            max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        };
        let (compiled, _) = audit_vault_before_deposit(&params, false).unwrap();
        let op_hex = opening_to_hex(compiled.opening()).unwrap();
        let root = compiled.root_address().to_bech32();
        let [rem, reset] = state_counters(compiled.opening());
        let st = AgentVaultState {
            schema: VAULT_STATE_SCHEMA.to_string(),
            vault_id: "agent-01".to_string(),
            label: "Primary Agent".to_string(),
            created_at_unix: 1_760_000_000,
            params: VaultConfig {
                spending_key: params.spending_key.to_bech32(),
                recovery_key: params.recovery_key.to_bech32(),
                payout_recipient: None,
                start_height: params.start_height,
                period_blocks: params.period_blocks,
                budget_micronoid: params.budget_micronoid,
                max_payout_micronoid: params.max_payout_micronoid,
                min_retained_micronoid: params.min_retained_micronoid,
                recover_at: params.recover_at,
                max_fee_micronoid: params.max_fee_micronoid,
            },
            initial_root_address: root.clone(),
            current_root_address: root,
            initial_opening_hex: op_hex.clone(),
            history_base_opening_hex: None,
            current_opening_hex: op_hex,
            tracked_balance_micronoid: 5_000_000_000,
            remaining_budget_micronoid: rem,
            next_reset_height: reset,
            last_noid_tip: 300_000,
            observed_confirmed_tip: 300_000,
            next_receipt_seq: 1,
            backup_seq: 0,
            last_backup_at_unix: None,
            closed: false,
            pending_tx: None,
            past_roots: Vec::new(),
            past_root_scan_cursor: 0,
            history: Vec::new(),
        };
        st.save_new(&vault_path).unwrap();
        let mut pol = HostPolicy::default();
        pol.frozen = true;
        pol.save(&vault_path).unwrap();

        let pass = Passphrase::new("backup-passphrase-strong-1".into()).unwrap();
        let wrong = Passphrase::new("backup-passphrase-wrong-9".into()).unwrap();

        let summary = pack_backup(&vault_path, &backup_path, &pass, KdfParams::fast_for_tests()).unwrap();
        assert!(summary.ok);
        assert_eq!(summary.seq, 1);

        assert!(verify_backup(&backup_path, &wrong).is_err());
        let ver = verify_backup(&backup_path, &pass).unwrap();
        assert_eq!(ver.outer_sha256, summary.outer_sha256);

        // Restore into clean directory
        restore_backup(&backup_path, &restored_path, &pass, false).unwrap();
        let restored_st = AgentVaultState::load(&restored_path).unwrap();
        assert_eq!(restored_st, st);
        let restored_pol = HostPolicy::load_or_default(&restored_path).unwrap();
        assert!(restored_pol.frozen);

        // Refuses overwrite by default
        assert!(restore_backup(&backup_path, &restored_path, &pass, false).is_err());

        // Tampered outer sha256 rejected
        let mut raw = std::fs::read_to_string(&backup_path).unwrap();
        raw = raw.replace(&summary.outer_sha256, &"00".repeat(32));
        std::fs::write(&backup_path, raw).unwrap();
        assert!(verify_backup(&backup_path, &pass).is_err());
    }
}
