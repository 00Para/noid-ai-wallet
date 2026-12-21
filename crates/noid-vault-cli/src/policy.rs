//! Layer-2 Host Policy Daemon state & audit log (strictly outside LLM context).
//!
//! Even though Parano1d L1 consensus enforces hard per-period caps, reserve floor, and cold
//! recovery, Layer-2 Host Policy adds instant operational guardrails:
//! - Instant Freeze (`frozen: true`) — stops agent spends immediately at any block height
//! - Optional recipient allowlist (`require_allowlist` + `recipient_allowlist`)
//! - Human approval threshold (`approval_threshold_micronoid`)
//! - Optional soft per-payment cap (`max_single_pay_micronoid`)
//! - Append-only local audit log (`<vault>.audit.jsonl`) recording every allowed and blocked spend

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use noid_vault_core::parse_noid_address;
use serde::{Deserialize, Serialize};

use crate::fs_hardening::{
    append_line_0600, read_regular_file_bounded, system_now_unix, write_atomic_0600,
};
use crate::store::{audit_log_path, policy_path_for, MAX_MEMO_BYTES};

pub const HOST_POLICY_SCHEMA: &str = "no1d-host-policy-v1";
pub const AUDIT_LOG_SCHEMA: &str = "no1d-host-audit-v1";
pub const MAX_POLICY_FILE_BYTES: usize = 256 * 1024;
pub const MAX_AUDIT_LOG_BYTES: usize = 16 * 1024 * 1024;

/// Path to the lock-free freeze marker file (`<vault_path>.freeze`).
/// Written atomically BEFORE acquiring `VaultLock` so an operator freeze immediately
/// stops any in-flight payment that is currently proving before broadcast (M-1).
pub fn freeze_marker_path(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".freeze");
    PathBuf::from(os)
}

/// Atomically create the lock-free freeze marker (`0600`). Does NOT acquire `VaultLock`.
pub fn write_freeze_marker(vault_path: &Path) -> Result<(), String> {
    let payload = format!("frozen_at_unix={}\n", system_now_unix());
    write_atomic_0600(&freeze_marker_path(vault_path), payload.as_bytes(), false)
}

/// Remove the lock-free freeze marker after policy unfreeze.
pub fn clear_freeze_marker(vault_path: &Path) -> Result<(), String> {
    let path = freeze_marker_path(vault_path);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove freeze marker {}: {e}", path.display())),
    }
}

/// Fast lock-free check whether the freeze marker is currently present.
pub fn is_freeze_marker_active(vault_path: &Path) -> bool {
    std::fs::symlink_metadata(freeze_marker_path(vault_path)).is_ok()
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    pub schema: String,
    pub frozen: bool,
    /// Prompt-Injection Tripwire: when true, any L1-cap, reserve, or allowlist violation
    /// automatically freezes the agent vault until the human operator explicitly resumes it.
    #[serde(default = "default_true")]
    pub auto_freeze_on_violation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tripwire_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tripwire_at_unix: Option<u64>,
    pub require_allowlist: bool,
    pub recipient_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_threshold_micronoid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_single_pay_micronoid: Option<u64>,
    pub memo_max_bytes: usize,
    #[serde(default)]
    pub allow_multi_utxo: bool,
    pub updated_at_unix: u64,
}

impl Default for HostPolicy {
    fn default() -> Self {
        Self {
            schema: HOST_POLICY_SCHEMA.to_string(),
            frozen: false,
            auto_freeze_on_violation: true,
            last_tripwire_reason: None,
            last_tripwire_at_unix: None,
            require_allowlist: false,
            recipient_allowlist: Vec::new(),
            approval_threshold_micronoid: None,
            max_single_pay_micronoid: None,
            memo_max_bytes: 128,
            allow_multi_utxo: false,
            updated_at_unix: system_now_unix(),
        }
    }
}

impl HostPolicy {
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        if self.schema != HOST_POLICY_SCHEMA {
            return Err(format!("unsupported host policy schema {}", self.schema));
        }
        if self.memo_max_bytes == 0 || self.memo_max_bytes > MAX_MEMO_BYTES {
            return Err(format!("memo_max_bytes must be 1..={MAX_MEMO_BYTES}"));
        }
        if let Some(cap) = self.max_single_pay_micronoid {
            if cap == 0 {
                return Err("max_single_pay_micronoid must be > 0 when set".to_string());
            }
        }
        let mut norm = BTreeSet::new();
        for addr_raw in &self.recipient_allowlist {
            let parsed = parse_noid_address(addr_raw)?;
            norm.insert(parsed.to_bech32());
        }
        self.recipient_allowlist = norm.into_iter().collect();
        Ok(())
    }

    pub fn load_or_default(vault_path: &Path) -> Result<Self, String> {
        let path = policy_path_for(vault_path);
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(&path)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_POLICY_FILE_BYTES, true)?;
        let mut p: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse host policy {}: {e}", path.display()))?;
        p.validate_and_normalize()?;
        Ok(p)
    }

    pub fn save(&mut self, vault_path: &Path) -> Result<(), String> {
        self.updated_at_unix = system_now_unix();
        self.validate_and_normalize()?;
        let path = policy_path_for(vault_path);
        let was_frozen = if path.exists() {
            Self::load(&path).map(|prev| prev.frozen).unwrap_or(false)
        } else {
            false
        };
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize host policy: {e}"))?;
        write_atomic_0600(&path, &data, false)?;
        // Keep the lock-free freeze marker synchronized on explicit frozen -> unfrozen transitions
        // without clobbering a concurrent lock-free freeze written during an unrelated `policy set`.
        if was_frozen && !self.frozen {
            let _ = clear_freeze_marker(vault_path);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireApproval {
        threshold_micronoid: u64,
        reason: String,
    },
    Block {
        code: String,
        reason: String,
    },
}

fn is_forbidden_memo_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// Sanitize and validate an untrusted memo string from an AI agent.
pub fn validate_memo(memo: &str, max_bytes: usize) -> Result<String, String> {
    if memo.len() > max_bytes {
        return Err(format!("memo exceeds {max_bytes} bytes"));
    }
    if memo.chars().any(is_forbidden_memo_char) {
        return Err(
            "memo must not contain control, bidi, invisible, or line-separator characters"
                .to_string(),
        );
    }
    Ok(memo.to_string())
}

/// Evaluate Layer-2 host policy before invoking the L1 prover. Always fail-closed.
pub fn evaluate_policy(
    policy: &HostPolicy,
    to_raw: &str,
    amount_micronoid: u64,
    memo: &str,
    human_approved: bool,
) -> PolicyDecision {
    if policy.frozen {
        return PolicyDecision::Block {
            code: "blocked_frozen".to_string(),
            reason: "Agent vault is frozen by host kill-switch".to_string(),
        };
    }

    if amount_micronoid == 0 {
        return PolicyDecision::Block {
            code: "blocked_invalid_amount".to_string(),
            reason: "Payment amount must be greater than zero".to_string(),
        };
    }

    let canonical_to = match parse_noid_address(to_raw) {
        Ok(a) => a.to_bech32(),
        Err(e) => {
            return PolicyDecision::Block {
                code: "blocked_invalid_recipient".to_string(),
                reason: e,
            };
        }
    };

    if let Err(e) = validate_memo(memo, policy.memo_max_bytes) {
        return PolicyDecision::Block {
            code: "blocked_invalid_memo".to_string(),
            reason: e,
        };
    }

    if policy.require_allowlist && !policy.recipient_allowlist.contains(&canonical_to) {
        return PolicyDecision::Block {
            code: "blocked_allowlist".to_string(),
            reason: format!("Recipient {canonical_to} is not on the host allowlist"),
        };
    }

    if let Some(cap) = policy.max_single_pay_micronoid {
        if amount_micronoid > cap {
            return PolicyDecision::Block {
                code: "blocked_host_cap".to_string(),
                reason: format!(
                    "Amount {amount_micronoid} μNOID exceeds host single-payment cap {cap} μNOID"
                ),
            };
        }
    }

    if let Some(threshold) = policy.approval_threshold_micronoid {
        if amount_micronoid > threshold && !human_approved {
            return PolicyDecision::RequireApproval {
                threshold_micronoid: threshold,
                reason: format!(
                    "Amount {amount_micronoid} μNOID exceeds human approval threshold {threshold} μNOID"
                ),
            };
        }
    }

    PolicyDecision::Allow
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub schema: String,
    pub timestamp_unix: u64,
    pub vault_id: String,
    pub event: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_micronoid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub detail: String,
}

pub fn sanitize_audit_detail(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(240)
        .collect();
    cleaned.trim().to_string()
}

pub fn append_audit_entry(vault_path: &Path, mut entry: AuditEntry) -> Result<(), String> {
    entry.schema = AUDIT_LOG_SCHEMA.to_string();
    entry.detail = sanitize_audit_detail(&entry.detail);
    let line = serde_json::to_string(&entry).map_err(|e| format!("serialize audit entry: {e}"))?;
    append_line_0600(&audit_log_path(vault_path), &line)
}

pub fn read_audit_entries(vault_path: &Path, limit: usize) -> Result<Vec<AuditEntry>, String> {
    let path = audit_log_path(vault_path);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = read_regular_file_bounded(&path, MAX_AUDIT_LOG_BYTES, true)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("audit log {} is not valid UTF-8", path.display()))?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(e) = serde_json::from_str::<AuditEntry>(line) {
            if e.schema == AUDIT_LOG_SCHEMA {
                out.push(e);
            }
        }
    }
    if out.len() > limit {
        let start = out.len() - limit;
        out = out.split_off(start);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use noid_vault_core::addr;

    #[test]
    fn host_policy_blocks_frozen_allowlist_and_threshold() {
        let allowed = addr([0x33; 32]).to_bech32();
        let attacker = addr([0x99; 32]).to_bech32();
        let mut p = HostPolicy::default();
        p.require_allowlist = true;
        p.recipient_allowlist = vec![allowed.clone()];
        p.approval_threshold_micronoid = Some(10_000_000);
        p.validate_and_normalize().unwrap();

        // Attacker blocked by allowlist
        match evaluate_policy(&p, &attacker, 1_000_000, "test", false) {
            PolicyDecision::Block { code, .. } => assert_eq!(code, "blocked_allowlist"),
            other => panic!("expected blocked_allowlist, got {other:?}"),
        }

        // Allowed recipient above threshold requires human approval
        match evaluate_policy(&p, &allowed, 20_000_000, "api-call", false) {
            PolicyDecision::RequireApproval { .. } => {}
            other => panic!("expected RequireApproval, got {other:?}"),
        }

        // With human approval -> allowed
        assert_eq!(
            evaluate_policy(&p, &allowed, 20_000_000, "api-call", true),
            PolicyDecision::Allow
        );

        // Frozen overrides even human approval
        p.frozen = true;
        match evaluate_policy(&p, &allowed, 1_000_000, "api-call", true) {
            PolicyDecision::Block { code, .. } => assert_eq!(code, "blocked_frozen"),
            other => panic!("expected blocked_frozen, got {other:?}"),
        }

        // Control chars and L-5 bidi/invisible/line-separator chars in memo rejected
        p.frozen = false;
        for bad in [
            "bad\ninjection",
            "bidi\u{202E}spoof",
            "zero\u{200B}width",
            "bom\u{FEFF}char",
            "line\u{2028}sep",
            "para\u{2029}sep",
            "isolate\u{2066}char",
        ] {
            match evaluate_policy(&p, &allowed, 1_000_000, bad, false) {
                PolicyDecision::Block { code, .. } => assert_eq!(code, "blocked_invalid_memo"),
                other => panic!("expected blocked_invalid_memo for {bad:?}, got {other:?}"),
            }
        }
    }
}
