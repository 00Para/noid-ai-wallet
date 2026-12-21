//! Crash-safe persistent store for Parano1d `period_budget_wallet` Agent Vault shards.
//!
//! Security & persistence invariants:
//! - Strict `#[serde(deny_unknown_fields)]` on every persisted struct.
//! - Every `load()` validates schema version, `MmVaultParams`, canonical 699-byte `ObjectOpening`
//!   decoding + `check_mm_vault_opening`, program/policy invariance between `initial_opening_hex`
//!   and `current_opening_hex`, exact `state_counters` parity, and pending intent integrity.
//! - Append-only `<vault>.successors.jsonl` persists every 699-byte successor opening BEFORE any
//!   transaction is broadcast and fails CLOSED if the log has a torn or corrupted line.
//! - Atomic `0600` temp-file + `fsync` + rename writes with `MAX_VAULT_STATE_FILE_BYTES` (4 MiB)
//!   enforced before writing.

use std::path::{Path, PathBuf};

use noid_core::Block128;
use noid_tx::experimental_object::{ObjectIntent, ObjectOpening};
use noid_tx::hash_paged_spend;
use noid_vault_core::{
    build_mm_vault, check_mm_vault_opening, check_mm_vault_params, parse_noid_address,
    state_counters, MmVaultParams, MM_VAULT_OPENING_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::fs_hardening::{
    append_line_0600, read_regular_file_bounded, validate_canonical_lower_hex, write_atomic_0600,
};
use crate::secret::sha256_hex;

pub const VAULT_STATE_SCHEMA: &str = "no1d-agent-vault-state-v1";
pub const SUCCESSOR_LOG_SCHEMA: &str = "no1d-agent-vault-successor-log-v1";
pub const MAX_VAULT_STATE_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SUCCESSOR_LOG_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RETAINED_HISTORY: usize = 512;
pub const MAX_VAULT_ID_LEN: usize = 64;
pub const MAX_MEMO_BYTES: usize = 512;

pub fn validate_vault_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_VAULT_ID_LEN {
        return Err(format!("vault_id length must be 1..={MAX_VAULT_ID_LEN}"));
    }
    let bytes = id.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err("vault_id must start with lowercase ASCII letter or digit".to_string());
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err("vault_id may only contain a-z, 0-9, '-', '_'".to_string());
    }
    Ok(())
}

pub fn decode_vault_opening(label: &str, opening_hex: &str) -> Result<ObjectOpening, String> {
    let bytes = validate_canonical_lower_hex(label, opening_hex, MM_VAULT_OPENING_BYTES)?;
    let opening = ObjectOpening::from_bytes(&bytes)
        .map_err(|e| format!("{label}: decode ObjectOpening failed: {e:?}"))?;
    check_mm_vault_opening(&opening)
        .map_err(|e| format!("{label}: opening failed consensus guard: {e}"))?;
    Ok(opening)
}

pub fn opening_bytes(opening: &ObjectOpening) -> Result<[u8; MM_VAULT_OPENING_BYTES], String> {
    opening
        .to_bytes()
        .map_err(|e| format!("encode ObjectOpening: {e:?}"))
}

pub fn opening_to_hex(opening: &ObjectOpening) -> Result<String, String> {
    Ok(hex::encode(opening_bytes(opening)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultTxKind {
    Pay,
    Recover,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub spending_key: String,
    pub recovery_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payout_recipient: Option<String>,
    pub start_height: u64,
    pub period_blocks: u64,
    pub budget_micronoid: u64,
    pub max_payout_micronoid: u64,
    pub min_retained_micronoid: u64,
    pub recover_at: u64,
    pub max_fee_micronoid: u64,
}

impl VaultConfig {
    pub fn to_mm_params(&self) -> Result<MmVaultParams, String> {
        let spending_key = parse_noid_address(&self.spending_key)?;
        let recovery_key = parse_noid_address(&self.recovery_key)?;
        let payout_recipient = match &self.payout_recipient {
            Some(raw) => Some(parse_noid_address(raw)?),
            None => None,
        };
        let params = MmVaultParams {
            spending_key,
            recovery_key,
            payout_recipient,
            start_height: self.start_height,
            period_blocks: self.period_blocks,
            budget_micronoid: self.budget_micronoid,
            max_payout_micronoid: self.max_payout_micronoid,
            min_retained_micronoid: self.min_retained_micronoid,
            recover_at: self.recover_at,
            max_fee_micronoid: self.max_fee_micronoid,
        };
        check_mm_vault_params(&params).map_err(|e| format!("invalid vault params: {e}"))?;
        Ok(params)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingVaultSend {
    pub kind: VaultTxKind,
    pub txid: String,
    pub intent_hex: String,
    pub to: String,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub memo: String,
    pub created_height: u64,
    pub prev_root_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_opening_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_root_address: Option<String>,
    pub expected_next_balance_micronoid: u64,
    #[serde(default)]
    pub observed_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_slot_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_creation_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_opening_hex: Option<String>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastRootRecord {
    /// Compact 16-byte `ObjectOpening.state` (32 lowercase hex chars, big-endian `u128`).
    /// Reconstructs the exact 699-byte `ObjectOpening` from `initial_opening_hex` + `state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_hex: Option<String>,
    /// Legacy 699-byte opening hex kept ONLY for backward-compatible loading of older vaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_hex: Option<String>,
    pub root_address: String,
    pub retired_at_height: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub last_balance_micronoid: u64,
}

impl PastRootRecord {
    pub fn from_opening(
        opening: &ObjectOpening,
        retired_at_height: u64,
        last_balance_micronoid: u64,
    ) -> Self {
        Self {
            state_hex: Some(hex::encode(opening.state.0.to_be_bytes())),
            opening_hex: None,
            root_address: opening.root().to_bech32(),
            retired_at_height,
            last_balance_micronoid,
        }
    }
}

/// Reconstruct and validate a `PastRootRecord`'s 699-byte `ObjectOpening` against the vault's
/// immutable `initial_opening` template. Supports compact `state_hex` (32 hex chars) and legacy
/// full `opening_hex` (1,398 hex chars).
pub fn resolve_past_root_opening(
    initial_opening: &ObjectOpening,
    rec: &PastRootRecord,
) -> Result<ObjectOpening, String> {
    if let Some(ref sh) = rec.state_hex {
        let bytes = validate_canonical_lower_hex("past_roots.state_hex", sh, 16)?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| "past_roots.state_hex must be 16 bytes".to_string())?;
        let val = u128::from_be_bytes(arr);
        let mut op = initial_opening.clone();
        op.state = Block128(val);
        check_mm_vault_opening(&op)
            .map_err(|e| format!("past_roots.state_hex: opening failed consensus guard: {e}"))?;
        if op.root().to_bech32() != rec.root_address {
            return Err("past_roots entry root_address mismatch".to_string());
        }
        if let Some(ref oh) = rec.opening_hex {
            let pop = decode_vault_opening("past_roots.opening_hex", oh)?;
            if opening_bytes(&pop)? != opening_bytes(&op)? {
                return Err("past_roots entry state_hex/opening_hex mismatch".to_string());
            }
        }
        return Ok(op);
    }
    if let Some(ref oh) = rec.opening_hex {
        let pop = decode_vault_opening("past_roots.opening_hex", oh)?;
        if pop.program != initial_opening.program
            || pop.claim_authority != initial_opening.claim_authority
            || pop.recovery_authority != initial_opening.recovery_authority
            || pop.deadline != initial_opening.deadline
            || pop.claim_recipient != initial_opening.claim_recipient
            || pop.recovery_recipient != initial_opening.recovery_recipient
            || pop.rules != initial_opening.rules
        {
            return Err("past_roots entry drifted from vault policy".to_string());
        }
        if pop.root().to_bech32() != rec.root_address {
            return Err("past_roots entry root_address mismatch".to_string());
        }
        return Ok(pop);
    }
    Err("past_root missing state_hex and opening_hex".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultReceipt {
    pub seq: u64,
    pub kind: VaultTxKind,
    pub txid: String,
    pub to: String,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub memo: String,
    pub height: u64,
    pub inclusion_height: u64,
    pub block_hash: String,
    pub prev_root_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_root_address: Option<String>,
    pub opening_sha256: String,
    pub finalized_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessorLogEntry {
    pub schema: String,
    pub vault_id: String,
    pub seq: u64,
    pub txid: String,
    pub prev_root_address: String,
    pub next_root_address: String,
    pub next_opening_hex: String,
    pub opening_sha256: String,
    pub created_height: u64,
    pub created_at_unix: u64,
}

pub fn successor_log_path(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".successors.jsonl");
    PathBuf::from(os)
}

pub fn policy_path_for(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".policy.json");
    PathBuf::from(os)
}

pub fn audit_log_path(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".audit.jsonl");
    PathBuf::from(os)
}

/// Fail-closed check of `<vault>.successors.jsonl`. Refuses torn trailing lines (missing `\n`),
/// malformed JSON, or corrupted 699-byte openings.
pub fn verify_successor_log_intact(vault_path: &Path) -> Result<Vec<SuccessorLogEntry>, String> {
    let log_path = successor_log_path(vault_path);
    if !log_path.exists() {
        return Ok(Vec::new());
    }
    let bytes = read_regular_file_bounded(&log_path, MAX_SUCCESSOR_LOG_BYTES, true)?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if *bytes.last().unwrap_or(&0) != b'\n' {
        return Err(format!(
            "damaged successor log {}: missing trailing newline (torn write detected; refusing mutation)",
            log_path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("damaged successor log {}: invalid UTF-8", log_path.display()))?;
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(format!(
                "damaged successor log {} line {}: empty line",
                log_path.display(),
                idx + 1
            ));
        }
        let entry: SuccessorLogEntry = serde_json::from_str(line).map_err(|e| {
            format!(
                "damaged successor log {} line {}: {e}",
                log_path.display(),
                idx + 1
            )
        })?;
        if entry.schema != SUCCESSOR_LOG_SCHEMA {
            return Err(format!(
                "damaged successor log {} line {}: unsupported schema {}",
                log_path.display(),
                idx + 1,
                entry.schema
            ));
        }
        let opening = decode_vault_opening("successor_log.next_opening_hex", &entry.next_opening_hex)?;
        if opening.root().to_bech32() != entry.next_root_address {
            return Err(format!(
                "damaged successor log {} line {}: root address mismatch",
                log_path.display(),
                idx + 1
            ));
        }
        let digest = sha256_hex(&opening_bytes(&opening)?);
        if digest != entry.opening_sha256 {
            return Err(format!(
                "damaged successor log {} line {}: opening sha256 mismatch",
                log_path.display(),
                idx + 1
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Verify existing successor log integrity, then append a new 699-byte successor entry atomically (`0600`, `fsync`).
pub fn append_successor_log(vault_path: &Path, entry: &SuccessorLogEntry) -> Result<(), String> {
    let existing = verify_successor_log_intact(vault_path)?;
    if existing.iter().any(|e| e.txid == entry.txid && e.next_root_address == entry.next_root_address) {
        return Ok(());
    }
    let opening = decode_vault_opening("entry.next_opening_hex", &entry.next_opening_hex)?;
    if opening.root().to_bech32() != entry.next_root_address {
        return Err("successor entry root address mismatch".to_string());
    }
    if sha256_hex(&opening_bytes(&opening)?) != entry.opening_sha256 {
        return Err("successor entry sha256 mismatch".to_string());
    }
    let line = serde_json::to_string(entry).map_err(|e| format!("serialize successor entry: {e}"))?;
    append_line_0600(&successor_log_path(vault_path), &line)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepairLogReport {
    pub ok: bool,
    pub log_path: String,
    pub repaired: bool,
    pub kept_entries: usize,
    pub dropped_lines: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub damaged_backup_path: Option<String>,
    pub message: String,
}

fn parse_valid_successor_line(line: &str) -> Option<SuccessorLogEntry> {
    if line.trim().is_empty() {
        return None;
    }
    let entry: SuccessorLogEntry = serde_json::from_str(line).ok()?;
    if entry.schema != SUCCESSOR_LOG_SCHEMA {
        return None;
    }
    let opening = decode_vault_opening("successor_log.next_opening_hex", &entry.next_opening_hex).ok()?;
    if opening.root().to_bech32() != entry.next_root_address {
        return None;
    }
    let digest = sha256_hex(&opening_bytes(&opening).ok()?);
    if digest != entry.opening_sha256 {
        return None;
    }
    Some(entry)
}

/// Leniently read any valid complete entries from `<vault>.successors.jsonl`, returning
/// `(valid_entries, optional_damage_warning)`. Used during cold recovery (M-5) so a torn
/// trailing line never blocks recovering funds.
pub fn read_valid_successor_entries_lenient(
    vault_path: &Path,
) -> (Vec<SuccessorLogEntry>, Option<String>) {
    match verify_successor_log_intact(vault_path) {
        Ok(entries) => (entries, None),
        Err(err) => {
            let log_path = successor_log_path(vault_path);
            let mut valid = Vec::new();
            if let Ok(bytes) = read_regular_file_bounded(&log_path, MAX_SUCCESSOR_LOG_BYTES, true) {
                for chunk in bytes.split(|&b| b == b'\n') {
                    if let Ok(line) = std::str::from_utf8(chunk) {
                        if let Some(entry) = parse_valid_successor_line(line) {
                            valid.push(entry);
                        }
                    }
                }
            }
            (valid, Some(err))
        }
    }
}

/// Repair a torn/damaged `<vault>.successors.jsonl` by moving damaged bytes to
/// `<vault>.successors.jsonl.damaged` (`0600`) and keeping all cryptographically valid JSONL lines (M-5).
pub fn repair_successor_log(vault_path: &Path) -> Result<RepairLogReport, String> {
    let log_path = successor_log_path(vault_path);
    if !log_path.exists() {
        return Ok(RepairLogReport {
            ok: true,
            log_path: log_path.display().to_string(),
            repaired: false,
            kept_entries: 0,
            dropped_lines: 0,
            damaged_backup_path: None,
            message: "Successor log does not exist; nothing to repair".to_string(),
        });
    }
    if let Ok(entries) = verify_successor_log_intact(vault_path) {
        return Ok(RepairLogReport {
            ok: true,
            log_path: log_path.display().to_string(),
            repaired: false,
            kept_entries: entries.len(),
            dropped_lines: 0,
            damaged_backup_path: None,
            message: "Successor log is already intact".to_string(),
        });
    }

    let bytes = read_regular_file_bounded(&log_path, MAX_SUCCESSOR_LOG_BYTES, true)?;
    let mut valid_out = Vec::new();
    let mut damaged_out = Vec::new();
    let mut dropped_lines = 0usize;

    // Split preserving newline boundaries; check if final segment lacked a trailing newline.
    let mut start = 0usize;
    while start < bytes.len() {
        let rel_nl = bytes[start..].iter().position(|&b| b == b'\n');
        let (seg, has_nl, next_start) = match rel_nl {
            Some(pos) => (&bytes[start..start + pos], true, start + pos + 1),
            None => (&bytes[start..], false, bytes.len()),
        };
        if has_nl {
            if let Ok(line) = std::str::from_utf8(seg) {
                if parse_valid_successor_line(line).is_some() {
                    valid_out.extend_from_slice(seg);
                    valid_out.push(b'\n');
                    start = next_start;
                    continue;
                }
            }
        }
        damaged_out.extend_from_slice(seg);
        if has_nl {
            damaged_out.push(b'\n');
        }
        dropped_lines += 1;
        start = next_start;
    }

    let mut damaged_os = log_path.as_os_str().to_os_string();
    damaged_os.push(".damaged");
    let damaged_path = PathBuf::from(damaged_os);
    write_atomic_0600(&damaged_path, &damaged_out, false)?;
    write_atomic_0600(&log_path, &valid_out, false)?;

    // Confirm repaired log passes strict fail-closed verification.
    let verified = verify_successor_log_intact(vault_path)?;
    Ok(RepairLogReport {
        ok: true,
        log_path: log_path.display().to_string(),
        repaired: true,
        kept_entries: verified.len(),
        dropped_lines,
        damaged_backup_path: Some(damaged_path.display().to_string()),
        message: format!(
            "Repaired successor log: kept {} valid entries, quarantined {} damaged line(s) to {}",
            verified.len(),
            dropped_lines,
            damaged_path.display()
        ),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVaultState {
    pub schema: String,
    pub vault_id: String,
    pub label: String,
    pub created_at_unix: u64,
    pub params: VaultConfig,
    pub initial_root_address: String,
    pub current_root_address: String,
    pub initial_opening_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_base_opening_hex: Option<String>,
    pub current_opening_hex: String,
    pub tracked_balance_micronoid: u64,
    pub remaining_budget_micronoid: u64,
    pub next_reset_height: u64,
    pub last_noid_tip: u64,
    pub observed_confirmed_tip: u64,
    pub next_receipt_seq: u64,
    pub backup_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at_unix: Option<u64>,
    pub closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_tx: Option<PendingVaultSend>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub past_roots: Vec<PastRootRecord>,
    #[serde(default)]
    pub past_root_scan_cursor: usize,
    pub history: Vec<VaultReceipt>,
}

impl AgentVaultState {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != VAULT_STATE_SCHEMA {
            return Err(format!("unsupported vault state schema {}", self.schema));
        }
        validate_vault_id(&self.vault_id)?;
        if self.label.len() > 128 || self.label.chars().any(|c| c.is_control()) {
            return Err("invalid vault label".to_string());
        }
        let mm_params = self.params.to_mm_params()?;

        let initial_opening = decode_vault_opening("initial_opening_hex", &self.initial_opening_hex)?;
        let expected_compiled = build_mm_vault(&mm_params)
            .map_err(|e| format!("compile params for parity check: {e}"))?;
        if opening_bytes(&initial_opening)? != *expected_compiled.opening_bytes() {
            return Err("params do not match compiled initial_opening_hex (tampered vault params)".to_string());
        }
        let current_opening = decode_vault_opening("current_opening_hex", &self.current_opening_hex)?;

        if initial_opening.root().to_bech32() != self.initial_root_address {
            return Err("initial_root_address does not match initial_opening_hex".to_string());
        }
        if current_opening.root().to_bech32() != self.current_root_address {
            return Err("current_root_address does not match current_opening_hex".to_string());
        }

        // Program & policy invariance across initial and current openings.
        if initial_opening.program != current_opening.program
            || initial_opening.claim_authority != current_opening.claim_authority
            || initial_opening.recovery_authority != current_opening.recovery_authority
            || initial_opening.deadline != current_opening.deadline
            || initial_opening.claim_recipient != current_opening.claim_recipient
            || initial_opening.recovery_recipient != current_opening.recovery_recipient
            || initial_opening.rules != current_opening.rules
        {
            return Err("program/policy drift detected between initial and current opening".to_string());
        }

        if let Some(base_hex) = &self.history_base_opening_hex {
            let base = decode_vault_opening("history_base_opening_hex", base_hex)?;
            if base.program != initial_opening.program
                || base.claim_authority != initial_opening.claim_authority
                || base.recovery_authority != initial_opening.recovery_authority
                || base.deadline != initial_opening.deadline
                || base.claim_recipient != initial_opening.claim_recipient
                || base.recovery_recipient != initial_opening.recovery_recipient
                || base.rules != initial_opening.rules
            {
                return Err("history_base_opening_hex drifted from initial opening".to_string());
            }
        }

        let [rem_budget, next_reset] = state_counters(&current_opening);
        if self.remaining_budget_micronoid != rem_budget || self.next_reset_height != next_reset {
            return Err(format!(
                "accounting state mismatch against current_opening: stored=({}, {}) vs opening=({}, {})",
                self.remaining_budget_micronoid, self.next_reset_height, rem_budget, next_reset
            ));
        }

        if self.history.len() > MAX_RETAINED_HISTORY {
            return Err(format!(
                "retained history {} exceeds cap {}",
                self.history.len(),
                MAX_RETAINED_HISTORY
            ));
        }

        for pr in &self.past_roots {
            let _ = resolve_past_root_opening(&initial_opening, pr)?;
        }

        if let Some(pending) = &self.pending_tx {
            let intent_bytes = hex::decode(&pending.intent_hex)
                .map_err(|_| "pending_tx.intent_hex is invalid hex".to_string())?;
            let intent = ObjectIntent::from_bytes(&intent_bytes)
                .map_err(|e| format!("pending_tx.intent_hex invalid ObjectIntent: {e:?}"))?;
            let expected_opening = if let Some(ref th) = pending.target_opening_hex {
                let top = decode_vault_opening("pending_tx.target_opening_hex", th)?;
                if top.program != initial_opening.program
                    || top.claim_authority != initial_opening.claim_authority
                    || top.recovery_authority != initial_opening.recovery_authority
                    || top.deadline != initial_opening.deadline
                    || top.claim_recipient != initial_opening.claim_recipient
                    || top.recovery_recipient != initial_opening.recovery_recipient
                    || top.rules != initial_opening.rules
                {
                    return Err("pending_tx.target_opening_hex drifted from vault policy".to_string());
                }
                top
            } else {
                current_opening.clone()
            };
            if opening_bytes(&intent.opening)? != opening_bytes(&expected_opening)? {
                return Err("pending_tx.intent_hex opening does not match target/current opening".to_string());
            }
            let expected_txid = hex::encode(
                hash_paged_spend(&intent.spend.pages)
                    .map_err(|e| format!("hash pending intent txid: {e:?}"))?
                    .0,
            );
            if expected_txid != pending.txid {
                return Err("pending_tx.txid does not match pending_tx.intent_hex".to_string());
            }
            let _ = parse_noid_address(&pending.to)?;
            if pending.memo.len() > MAX_MEMO_BYTES {
                return Err("pending_tx.memo exceeds max length".to_string());
            }
            if pending.kind == VaultTxKind::Pay {
                let next_hex = pending
                    .next_opening_hex
                    .as_deref()
                    .ok_or_else(|| "pending Pay missing next_opening_hex".to_string())?;
                let next_root = pending
                    .next_root_address
                    .as_deref()
                    .ok_or_else(|| "pending Pay missing next_root_address".to_string())?;
                let next_op = decode_vault_opening("pending_tx.next_opening_hex", next_hex)?;
                if next_op.root().to_bech32() != next_root {
                    return Err("pending_tx.next_root_address mismatch".to_string());
                }
                if next_op.program != initial_opening.program
                    || next_op.claim_authority != initial_opening.claim_authority
                    || next_op.recovery_authority != initial_opening.recovery_authority
                    || next_op.deadline != initial_opening.deadline
                    || next_op.claim_recipient != initial_opening.claim_recipient
                    || next_op.recovery_recipient != initial_opening.recovery_recipient
                    || next_op.rules != initial_opening.rules
                {
                    return Err("pending_tx.next_opening_hex drifted from vault policy".to_string());
                }
            }
        }
        Ok(())
    }

    pub fn current_opening(&self) -> Result<ObjectOpening, String> {
        decode_vault_opening("current_opening_hex", &self.current_opening_hex)
    }

    /// Effective remaining budget at `tip_height` (accounts for automatic period reset when
    /// `tip_height >= next_reset_height`).
    pub fn effective_remaining_budget_at(&self, tip_height: u64) -> u64 {
        if self.closed || tip_height >= self.params.recover_at {
            return 0;
        }
        if tip_height >= self.next_reset_height {
            self.params.budget_micronoid
        } else {
            self.remaining_budget_micronoid
        }
    }

    pub fn past_root_opening(&self, rec: &PastRootRecord) -> Result<ObjectOpening, String> {
        let initial_opening =
            decode_vault_opening("initial_opening_hex", &self.initial_opening_hex)?;
        resolve_past_root_opening(&initial_opening, rec)
    }

    pub fn past_root_opening_hex(&self, rec: &PastRootRecord) -> Result<String, String> {
        opening_to_hex(&self.past_root_opening(rec)?)
    }

    /// Compact any legacy `opening_hex` past_roots entries into 32-char `state_hex` records.
    pub fn compact_past_roots(&mut self) -> Result<(), String> {
        if self
            .past_roots
            .iter()
            .all(|r| r.opening_hex.is_none() && r.state_hex.is_some())
        {
            return Ok(());
        }
        let initial_opening =
            decode_vault_opening("initial_opening_hex", &self.initial_opening_hex)?;
        for rec in &mut self.past_roots {
            let op = resolve_past_root_opening(&initial_opening, rec)?;
            rec.state_hex = Some(hex::encode(op.state.0.to_be_bytes()));
            rec.opening_hex = None;
        }
        Ok(())
    }

    pub fn record_past_root(
        &mut self,
        opening_hex: &str,
        root_address: String,
        retired_at_height: u64,
        last_balance_micronoid: u64,
    ) -> Result<(), String> {
        let op = decode_vault_opening("record_past_root.opening_hex", opening_hex)?;
        if op.root().to_bech32() != root_address {
            return Err("record_past_root: root_address does not match opening_hex".to_string());
        }
        let state_hex = hex::encode(op.state.0.to_be_bytes());
        if let Some(existing) = self
            .past_roots
            .iter_mut()
            .find(|r| r.root_address == root_address)
        {
            existing.state_hex = Some(state_hex);
            existing.opening_hex = None;
            existing.last_balance_micronoid = last_balance_micronoid;
            return Ok(());
        }
        self.past_roots.push(PastRootRecord {
            state_hex: Some(state_hex),
            opening_hex: None,
            root_address,
            retired_at_height,
            last_balance_micronoid,
        });
        Ok(())
    }

    pub fn push_receipt(&mut self, receipt: VaultReceipt) {
        self.history.push(receipt);
        if self.history.len() > MAX_RETAINED_HISTORY {
            let overflow = self.history.len() - MAX_RETAINED_HISTORY;
            self.history.drain(0..overflow);
            if self.history_base_opening_hex.is_none() {
                self.history_base_opening_hex = Some(self.initial_opening_hex.clone());
            }
        }
    }

    pub fn save_new(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize vault state: {e}"))?;
        if data.len() > MAX_VAULT_STATE_FILE_BYTES {
            return Err(format!(
                "vault state size {} exceeds {} byte limit",
                data.len(),
                MAX_VAULT_STATE_FILE_BYTES
            ));
        }
        write_atomic_0600(path, &data, true)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize vault state: {e}"))?;
        if data.len() > MAX_VAULT_STATE_FILE_BYTES {
            return Err(format!(
                "vault state size {} exceeds {} byte limit",
                data.len(),
                MAX_VAULT_STATE_FILE_BYTES
            ));
        }
        write_atomic_0600(path, &data, false)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_VAULT_STATE_FILE_BYTES, true)?;
        let state: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse vault state {}: {e}", path.display()))?;
        state.validate()?;
        Ok(state)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShardStatus {
    pub path: String,
    pub vault_id: String,
    pub ready: bool,
    pub busy: bool,
    pub closed: bool,
    pub balance_micronoid: u64,
    pub effective_remaining_budget_micronoid: u64,
    pub next_reset_height: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShardPoolSummary {
    pub tip_height: u64,
    pub total_shards: usize,
    pub ready_shards: usize,
    pub busy_shards: usize,
    pub total_balance_micronoid: u64,
    pub total_available_budget_micronoid: u64,
    pub shards: Vec<ShardStatus>,
}

pub fn inspect_shard_pool(shard_paths: &[PathBuf], tip_height: u64) -> ShardPoolSummary {
    let mut shards = Vec::with_capacity(shard_paths.len());
    let mut ready_shards = 0usize;
    let mut busy_shards = 0usize;
    let mut total_balance = 0u64;
    let mut total_budget = 0u64;

    for p in shard_paths {
        match AgentVaultState::load(p) {
            Ok(st) => {
                let busy = st.pending_tx.is_some();
                let eff_budget = st.effective_remaining_budget_at(tip_height);
                let ready = !st.closed && !busy && tip_height < st.params.recover_at;
                if ready {
                    ready_shards += 1;
                }
                if busy {
                    busy_shards += 1;
                }
                total_balance = total_balance.saturating_add(st.tracked_balance_micronoid);
                if ready {
                    total_budget = total_budget.saturating_add(eff_budget);
                }
                shards.push(ShardStatus {
                    path: p.display().to_string(),
                    vault_id: st.vault_id,
                    ready,
                    busy,
                    closed: st.closed,
                    balance_micronoid: st.tracked_balance_micronoid,
                    effective_remaining_budget_micronoid: eff_budget,
                    next_reset_height: st.next_reset_height,
                    error: None,
                });
            }
            Err(e) => {
                shards.push(ShardStatus {
                    path: p.display().to_string(),
                    vault_id: String::new(),
                    ready: false,
                    busy: false,
                    closed: false,
                    balance_micronoid: 0,
                    effective_remaining_budget_micronoid: 0,
                    next_reset_height: 0,
                    error: Some(e),
                });
            }
        }
    }

    ShardPoolSummary {
        tip_height,
        total_shards: shard_paths.len(),
        ready_shards,
        busy_shards,
        total_balance_micronoid: total_balance,
        total_available_budget_micronoid: total_budget,
        shards,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noid_vault_core::{
        addr, audit_vault_before_deposit, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
    };

    fn make_state() -> AgentVaultState {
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
        let hex_op = opening_to_hex(compiled.opening()).unwrap();
        let root = compiled.root_address().to_bech32();
        let [rem, reset] = state_counters(compiled.opening());
        AgentVaultState {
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
            initial_opening_hex: hex_op.clone(),
            history_base_opening_hex: None,
            current_opening_hex: hex_op,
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
        }
    }

    #[test]
    fn state_save_load_and_torn_successor_log_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("agent-01.vault.json");
        let st = make_state();
        st.save_new(&vault_path).unwrap();
        let loaded = AgentVaultState::load(&vault_path).unwrap();
        assert_eq!(loaded, st);

        // Append valid successor entry.
        let op_bytes = hex::decode(&st.current_opening_hex).unwrap();
        let entry = SuccessorLogEntry {
            schema: SUCCESSOR_LOG_SCHEMA.to_string(),
            vault_id: st.vault_id.clone(),
            seq: 1,
            txid: "aa".repeat(32),
            prev_root_address: st.current_root_address.clone(),
            next_root_address: st.current_root_address.clone(),
            next_opening_hex: st.current_opening_hex.clone(),
            opening_sha256: sha256_hex(&op_bytes),
            created_height: 300_005,
            created_at_unix: 1_760_000_100,
        };
        append_successor_log(&vault_path, &entry).unwrap();
        assert_eq!(verify_successor_log_intact(&vault_path).unwrap().len(), 1);

        // Simulate SIGKILL torn write (partial trailing JSON without newline).
        let log_path = successor_log_path(&vault_path);
        let mut raw = std::fs::read(&log_path).unwrap();
        raw.extend_from_slice(b"{\"schema\":\"no1d-agent-vault-successor-log-v1\",\"txid\":\"torn");
        write_atomic_0600(&log_path, &raw, false).unwrap();

        // Must fail CLOSED on verify and append!
        assert!(verify_successor_log_intact(&vault_path).is_err());
        assert!(append_successor_log(&vault_path, &entry).is_err());
    }
}
