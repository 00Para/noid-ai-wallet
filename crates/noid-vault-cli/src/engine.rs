//! Vault lifecycle engine: create, sync, status, pay (with dry-run & crash-safe pre-submit
//! persistence), recover (with dry-run), and verifiable receipts.

use std::path::{Path, PathBuf};
use std::time::Duration;

use noid_tx::TxInput;
use noid_vault_core::{
    audit_vault_before_deposit, encode_vault_intent, parse_noid_address, prove_continuing_spend,
    prove_recovery_close, state_counters, verify_mm_vault_call, MmVaultParams, VaultSanityReport,
    MIN_CONTINUING_PAYMENT_FEE_BASE, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY, MIN_CLOSE_FEE,
    NOID_FINALITY_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::backup::{pack_backup, BackupSummary};
use crate::fs_hardening::{lock_vault_file, system_now_unix};
use crate::policy::{
    append_audit_entry, evaluate_policy, read_audit_entries, AuditEntry, HostPolicy,
    PolicyDecision,
};
use crate::rpc::{
    is_tx_final, rpc_block_count, rpc_epoch_anchor, rpc_estimate_fee, rpc_get_tx,
    rpc_object_instances, rpc_submit_tx_intent, NoidRpc,
};
use crate::secret::{sha256_hex, KdfParams, Passphrase, WalletFile};
use crate::store::{
    append_successor_log, decode_vault_opening, opening_bytes, opening_to_hex, validate_vault_id,
    verify_successor_log_intact, AgentVaultState, PendingVaultSend, SuccessorLogEntry, VaultConfig,
    VaultReceipt, VaultTxKind, SUCCESSOR_LOG_SCHEMA, VAULT_STATE_SCHEMA,
};

pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct CreateVaultRequest {
    pub vault_path: PathBuf,
    pub vault_id: String,
    pub label: String,
    pub spending_key: String,
    pub recovery_key: String,
    pub payout_recipient: Option<String>,
    pub start_height: u64,
    pub period_blocks: u64,
    pub budget_micronoid: u64,
    pub max_payout_micronoid: u64,
    pub min_retained_micronoid: u64,
    pub recover_at: u64,
    pub max_fee_micronoid: u64,
    pub allow_low_occupancy_fee: bool,
    pub backup_out: Option<PathBuf>,
    pub backup_passphrase: Option<Passphrase>,
    pub kdf_params: KdfParams,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateVaultReport {
    pub ok: bool,
    pub vault_path: String,
    pub vault_id: String,
    pub root_address: String,
    pub initial_opening_hex: String,
    pub opening_sha256: String,
    pub next_reset_height: u64,
    pub sanity: VaultSanityReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupSummary>,
    pub rpc_definition_json: Value,
}

/// Create a new Agent Vault:
/// 1. Audits all consensus & safety invariants (`audit_vault_before_deposit`).
/// 2. Persists `vault.json` (`0600`, no overwrite) and default `policy.json` (`0600`).
/// 3. If `backup_out` is provided (mandatory in Desktop UI), packs & round-trip verifies
///    `.no1dbackup` BEFORE returning `ok: true` (removing created files on failure -> fail-closed!).
pub fn create_vault(req: &CreateVaultRequest) -> Result<CreateVaultReport, String> {
    validate_vault_id(&req.vault_id)?;
    if req.backup_out.is_some() && req.backup_passphrase.is_none() {
        return Err("backup_passphrase is required when backup_out is set".to_string());
    }
    let cfg = VaultConfig {
        spending_key: parse_noid_address(&req.spending_key)?.to_bech32(),
        recovery_key: parse_noid_address(&req.recovery_key)?.to_bech32(),
        payout_recipient: match &req.payout_recipient {
            Some(r) => Some(parse_noid_address(r)?.to_bech32()),
            None => None,
        },
        start_height: req.start_height,
        period_blocks: req.period_blocks,
        budget_micronoid: req.budget_micronoid,
        max_payout_micronoid: req.max_payout_micronoid,
        min_retained_micronoid: req.min_retained_micronoid,
        recover_at: req.recover_at,
        max_fee_micronoid: req.max_fee_micronoid,
    };
    let mm_params: MmVaultParams = cfg.to_mm_params()?;
    let (compiled, sanity) = audit_vault_before_deposit(&mm_params, req.allow_low_occupancy_fee)
        .map_err(|e| format!("pre-deposit safety audit failed: {e}"))?;

    let opening_hex = opening_to_hex(compiled.opening())?;
    let opening_sha = sha256_hex(compiled.opening_bytes());
    let root = compiled.root_address().to_bech32();
    let [rem_budget, next_reset] = state_counters(compiled.opening());
    let now = system_now_unix();

    let mut state = AgentVaultState {
        schema: VAULT_STATE_SCHEMA.to_string(),
        vault_id: req.vault_id.clone(),
        label: if req.label.trim().is_empty() {
            req.vault_id.clone()
        } else {
            req.label.trim().to_string()
        },
        created_at_unix: now,
        params: cfg,
        initial_root_address: root.clone(),
        current_root_address: root.clone(),
        initial_opening_hex: opening_hex.clone(),
        history_base_opening_hex: None,
        current_opening_hex: opening_hex.clone(),
        tracked_balance_micronoid: 0,
        remaining_budget_micronoid: rem_budget,
        next_reset_height: next_reset,
        last_noid_tip: req.start_height,
        observed_confirmed_tip: 0,
        next_receipt_seq: 1,
        backup_seq: 0,
        closed: false,
        pending_tx: None,
        history: Vec::new(),
    };

    state.save_new(&req.vault_path)?;
    let mut policy = HostPolicy::default();
    if let Err(e) = policy.save(&req.vault_path) {
        let _ = std::fs::remove_file(&req.vault_path);
        return Err(e);
    }

    let backup = if let Some(backup_out) = &req.backup_out {
        let pass = req
            .backup_passphrase
            .as_ref()
            .ok_or_else(|| "backup_passphrase is required when backup_out is set".to_string())?;
        match pack_backup(&req.vault_path, backup_out, pass, req.kdf_params) {
            Ok(summary) => {
                state.backup_seq = summary.seq;
                state.save(&req.vault_path)?;
                Some(summary)
            }
            Err(e) => {
                // Fail-closed: never leave an unbacked-up vault active if mandatory backup failed.
                let _ = std::fs::remove_file(&req.vault_path);
                let _ = std::fs::remove_file(crate::store::policy_path_for(&req.vault_path));
                return Err(format!("mandatory .no1dbackup failed (vault creation aborted): {e}"));
            }
        }
    } else {
        None
    };

    let _ = append_audit_entry(
        &req.vault_path,
        AuditEntry {
            schema: String::new(),
            timestamp_unix: now,
            vault_id: req.vault_id.clone(),
            event: "vault_created".to_string(),
            outcome: "ok".to_string(),
            to: Some(root.clone()),
            amount_micronoid: None,
            txid: None,
            detail: format!(
                "budget={} period={} reserve={} recover_at={}",
                req.budget_micronoid, req.period_blocks, req.min_retained_micronoid, req.recover_at
            ),
        },
    );

    Ok(CreateVaultReport {
        ok: true,
        vault_path: req.vault_path.display().to_string(),
        vault_id: req.vault_id.clone(),
        root_address: root,
        initial_opening_hex: opening_hex,
        opening_sha256: opening_sha,
        next_reset_height: next_reset,
        sanity,
        backup,
        rpc_definition_json: mm_params.rpc_definition_json(),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultStatusReport {
    pub ok: bool,
    pub vault_id: String,
    pub label: String,
    pub current_root_address: String,
    pub initial_root_address: String,
    pub spending_key: String,
    pub recovery_key: String,
    pub closed: bool,
    pub busy: bool,
    pub frozen: bool,
    pub current_tip: u64,
    pub balance_micronoid: u64,
    pub reserve_floor_micronoid: u64,
    pub spendable_above_reserve_micronoid: u64,
    pub period_budget_micronoid: u64,
    pub remaining_budget_micronoid: u64,
    pub max_payout_micronoid: u64,
    pub max_fee_micronoid: u64,
    pub period_blocks: u64,
    pub next_reset_height: u64,
    pub blocks_until_reset: u64,
    pub recover_at: u64,
    pub blocks_until_recover: u64,
    pub can_recover_now: bool,
    pub finality_depth: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_tx: Option<PendingTxStatus>,
    pub policy: HostPolicy,
    pub history_len: usize,
    pub backup_seq: u64,
    pub backup_stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciled_action: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingTxStatus {
    pub kind: VaultTxKind,
    pub txid: String,
    pub to: String,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub memo: String,
    pub observed_confirmed: bool,
    pub confirmations: u64,
    pub finality_required: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inclusion_height: Option<u64>,
}

pub fn build_status_report(
    state: &AgentVaultState,
    policy: &HostPolicy,
    tip_height: u64,
    reconciled_action: Option<String>,
) -> VaultStatusReport {
    let eff_budget = state.effective_remaining_budget_at(tip_height);
    let spendable_above_reserve = state
        .tracked_balance_micronoid
        .saturating_sub(state.params.min_retained_micronoid);
    let blocks_until_reset = state.next_reset_height.saturating_sub(tip_height);
    let blocks_until_recover = state.params.recover_at.saturating_sub(tip_height);
    let can_recover_now = !state.closed && tip_height >= state.params.recover_at;

    let pending_tx = state.pending_tx.as_ref().map(|p| {
        let confs = match p.inclusion_height {
            Some(inc) if tip_height >= inc => tip_height - inc + 1,
            _ => 0,
        };
        PendingTxStatus {
            kind: p.kind,
            txid: p.txid.clone(),
            to: p.to.clone(),
            amount_micronoid: p.amount_micronoid,
            fee_micronoid: p.fee_micronoid,
            memo: p.memo.clone(),
            observed_confirmed: p.observed_confirmed,
            confirmations: confs,
            finality_required: NOID_FINALITY_DEPTH,
            inclusion_height: p.inclusion_height,
        }
    });

    VaultStatusReport {
        ok: true,
        vault_id: state.vault_id.clone(),
        label: state.label.clone(),
        current_root_address: state.current_root_address.clone(),
        initial_root_address: state.initial_root_address.clone(),
        spending_key: state.params.spending_key.clone(),
        recovery_key: state.params.recovery_key.clone(),
        closed: state.closed,
        busy: state.pending_tx.is_some(),
        frozen: policy.frozen,
        current_tip: tip_height,
        balance_micronoid: state.tracked_balance_micronoid,
        reserve_floor_micronoid: state.params.min_retained_micronoid,
        spendable_above_reserve_micronoid: spendable_above_reserve,
        period_budget_micronoid: state.params.budget_micronoid,
        remaining_budget_micronoid: eff_budget,
        max_payout_micronoid: state.params.max_payout_micronoid,
        max_fee_micronoid: state.params.max_fee_micronoid,
        period_blocks: state.params.period_blocks,
        next_reset_height: state.next_reset_height,
        blocks_until_reset,
        recover_at: state.params.recover_at,
        blocks_until_recover,
        can_recover_now,
        finality_depth: NOID_FINALITY_DEPTH,
        pending_tx,
        policy: policy.clone(),
        history_len: state.history.len(),
        backup_seq: state.backup_seq,
        backup_stale: state.backup_seq < state.next_receipt_seq,
        backup_error: None,
        reconciled_action,
    }
}

pub fn offline_vault_status(vault_path: &Path) -> Result<VaultStatusReport, String> {
    let state = AgentVaultState::load(vault_path)?;
    let policy = HostPolicy::load_or_default(vault_path)?;
    Ok(build_status_report(&state, &policy, state.last_noid_tip, None))
}

/// Sync vault state against live Parano1d RPC, enforcing 18-block finality before advancing
/// successor openings or clearing `pending_tx`.
pub fn sync_vault(
    vault_path: &Path,
    rpc: &dyn NoidRpc,
    auto_backup: Option<(&Path, &Passphrase, KdfParams)>,
) -> Result<VaultStatusReport, String> {
    let _lock = lock_vault_file(vault_path, DEFAULT_LOCK_TIMEOUT)?;
    verify_successor_log_intact(vault_path)?;
    let mut state = AgentVaultState::load(vault_path)?;
    let policy = HostPolicy::load_or_default(vault_path)?;

    let tip = rpc_block_count(rpc).map_err(|e| format!("sync blockCount: {e}"))?;
    if tip < state.observed_confirmed_tip {
        return Err(format!(
            "RPC tip regression detected (tip={tip} < observed_confirmed_tip={})",
            state.observed_confirmed_tip
        ));
    }
    state.last_noid_tip = tip;

    let mut reconciled_action: Option<String> = None;

    if let Some(mut pending) = state.pending_tx.clone() {
        if let Some(tx_info) = rpc_get_tx(rpc, &pending.txid).map_err(|e| format!("getTx: {e}"))? {
            if tx_info.confirmed {
                pending.observed_confirmed = true;
                pending.inclusion_height = tx_info.inclusion_height;
                pending.block_hash = tx_info.block_hash.clone();
                if let Some(inc) = tx_info.inclusion_height {
                    if inc > state.observed_confirmed_tip {
                        state.observed_confirmed_tip = inc;
                    }
                }
                if is_tx_final(&tx_info, tip) {
                    let inc_h = tx_info.inclusion_height.unwrap_or(tip);
                    let bh = tx_info.block_hash.unwrap_or_default();
                    let now = system_now_unix();
                    match pending.kind {
                        VaultTxKind::Pay => {
                            let next_hex = pending
                                .next_opening_hex
                                .clone()
                                .ok_or_else(|| "pending Pay missing next_opening_hex".to_string())?;
                            let next_op = decode_vault_opening("reconcile.next_opening", &next_hex)?;
                            // C5: Verify the successor UTXO actually exists on-chain before advancing opening!
                            let succ_slots = rpc_object_instances(rpc, &next_hex)
                                .map_err(|e| format!("verify successor on-chain: {e}"))?;
                            if succ_slots.is_empty() {
                                return Err(
                                    "refusing to advance opening: pending tx appears confirmed but successor UTXO is absent on-chain"
                                        .to_string(),
                                );
                            }
                            let next_root = next_op.root().to_bech32();
                            let [rem_budget, next_reset] = state_counters(&next_op);
                            let op_sha = sha256_hex(&opening_bytes(&next_op)?);

                            state.current_opening_hex = next_hex;
                            state.current_root_address = next_root.clone();
                            state.remaining_budget_micronoid = rem_budget;
                            state.next_reset_height = next_reset;
                            state.tracked_balance_micronoid = succ_slots.iter().map(|s| s.amount).sum();

                            let seq = state.next_receipt_seq;
                            state.next_receipt_seq = seq.saturating_add(1);
                            state.push_receipt(VaultReceipt {
                                seq,
                                kind: VaultTxKind::Pay,
                                txid: pending.txid.clone(),
                                to: pending.to.clone(),
                                amount_micronoid: pending.amount_micronoid,
                                fee_micronoid: pending.fee_micronoid,
                                memo: pending.memo.clone(),
                                height: pending.created_height,
                                inclusion_height: inc_h,
                                block_hash: bh,
                                prev_root_address: pending.prev_root_address.clone(),
                                next_root_address: Some(next_root),
                                opening_sha256: op_sha,
                                finalized_at_unix: now,
                            });
                            state.pending_tx = None;
                            reconciled_action = Some("finalized_pay".to_string());
                        }
                        VaultTxKind::Recover => {
                            let cur_op = state.current_opening()?;
                            let op_sha = sha256_hex(&opening_bytes(&cur_op)?);
                            // H3: Only mark closed when ZERO UTXOs remain at current_opening_hex.
                            let rem_slots = rpc_object_instances(rpc, &state.current_opening_hex)
                                .map_err(|e| format!("verify recovery closure: {e}"))?;
                            let rem_sum: u64 = rem_slots.iter().map(|s| s.amount).sum();
                            if rem_slots.is_empty() {
                                state.closed = true;
                                state.tracked_balance_micronoid = 0;
                            } else {
                                state.tracked_balance_micronoid = rem_sum;
                            }
                            let seq = state.next_receipt_seq;
                            state.next_receipt_seq = seq.saturating_add(1);
                            state.push_receipt(VaultReceipt {
                                seq,
                                kind: VaultTxKind::Recover,
                                txid: pending.txid.clone(),
                                to: pending.to.clone(),
                                amount_micronoid: pending.amount_micronoid,
                                fee_micronoid: pending.fee_micronoid,
                                memo: pending.memo.clone(),
                                height: pending.created_height,
                                inclusion_height: inc_h,
                                block_hash: bh,
                                prev_root_address: pending.prev_root_address.clone(),
                                next_root_address: None,
                                opening_sha256: op_sha,
                                finalized_at_unix: now,
                            });
                            state.pending_tx = None;
                            reconciled_action = Some(if state.closed {
                                "finalized_recover".to_string()
                            } else {
                                "finalized_partial_recover".to_string()
                            });
                        }
                    }
                } else {
                    state.pending_tx = Some(pending);
                    reconciled_action = Some("awaiting_finality".to_string());
                }
            } else {
                state.pending_tx = Some(pending);
            }
        } else if tip >= pending.created_height.saturating_add(NOID_FINALITY_DEPTH) {
            // C3 Anti-Bricking Reconciliation: tx is not on-chain past finality grace window.
            // Verify on-chain object instances to safely clear expired/dropped pending_tx.
            let cur_slots = rpc_object_instances(rpc, &state.current_opening_hex)
                .map_err(|e| format!("reconcile current instances: {e}"))?;
            let succ_exists = match &pending.next_opening_hex {
                Some(nh) => !rpc_object_instances(rpc, nh)
                    .map_err(|e| format!("reconcile successor instances: {e}"))?
                    .is_empty(),
                None => false,
            };
            if !cur_slots.is_empty() && !succ_exists {
                let cleared_txid = pending.txid.clone();
                state.pending_tx = None;
                state.tracked_balance_micronoid = cur_slots.iter().map(|s| s.amount).sum();
                reconciled_action = Some("cleared_expired_pending".to_string());
                let _ = append_audit_entry(
                    vault_path,
                    AuditEntry {
                        schema: String::new(),
                        timestamp_unix: system_now_unix(),
                        vault_id: state.vault_id.clone(),
                        event: "pending_reconciled".to_string(),
                        outcome: "cleared_expired_pending".to_string(),
                        to: Some(pending.to),
                        amount_micronoid: Some(pending.amount_micronoid),
                        txid: Some(cleared_txid),
                        detail: format!(
                            "Unmined pending tx expired past block {}; cleared safely (funds intact)",
                            pending.created_height + NOID_FINALITY_DEPTH
                        ),
                    },
                );
            }
        }
    }

    // Refresh live balance from on-chain object instances when not closed and no in-flight tx.
    if !state.closed && state.pending_tx.is_none() {
        let instances = rpc_object_instances(rpc, &state.current_opening_hex)
            .map_err(|e| format!("getObjectInstances: {e}"))?;
        let sum: u64 = instances.iter().map(|s| s.amount).sum();
        state.tracked_balance_micronoid = sum;
    }

    state.save(vault_path)?;

    let mut backup_error: Option<String> = None;
    if let Some((backup_out, pass, kdf)) = auto_backup {
        let needs_refresh = state.backup_seq < state.next_receipt_seq
            || reconciled_action.as_deref() == Some("finalized_pay")
            || reconciled_action.as_deref() == Some("finalized_recover");
        if needs_refresh {
            match pack_backup(vault_path, backup_out, pass, kdf) {
                Ok(b) => {
                    state.backup_seq = b.seq;
                    state.save(vault_path)?;
                }
                Err(e) => {
                    backup_error = Some(format!(".no1dbackup auto-refresh failed: {e}"));
                }
            }
        }
    }

    let mut report = build_status_report(&state, &policy, tip, reconciled_action);
    report.backup_error = backup_error;
    Ok(report)
}

#[derive(Clone, Debug)]
pub struct PayRequest {
    pub vault_path: PathBuf,
    pub to: String,
    pub amount_micronoid: u64,
    pub memo: String,
    pub dry_run: bool,
    pub human_approved: bool,
    pub retry_pending: bool,
    /// When true (set by MCP agent daemon or live agent spends), security violations
    /// trip `policy.auto_freeze_on_violation` and automatically freeze the vault!
    pub enforce_tripwire: bool,
    /// Optional verified escrow/subscription contract JSON file when funding a contract UTXO.
    /// Rust verifies the 699-byte L1 opening, confirms `root_address == to` & cold `recovery_key`
    /// custody, and evaluates `HostPolicy.recipient_allowlist` against the true counterparty.
    pub contract_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PayReport {
    pub ok: bool,
    pub dry_run: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_code: Option<String>,
    #[serde(default)]
    pub tripwire_triggered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub to: String,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub remaining_budget_after_micronoid: u64,
    pub balance_after_micronoid: u64,
    pub next_reset_height: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_root_address: Option<String>,
}

/// Execute a Layer-2 + Layer-1 guarded agent payment.
///
/// Crash-safety & security order:
/// 1. Acquire exclusive `VaultLock` & verify successor log integrity (fail-closed on torn log).
/// 2. Evaluate Layer-2 `HostPolicy` (freeze / allowlist / approval threshold / memo) & log audit entry.
/// 3. Refuse if vault is closed, busy with another `pending_tx`, or `tip >= recover_at`.
/// 4. Query live object instance slot, epoch anchor, and estimated fee; enforce L1 budget & reserve.
/// 5. Prove `CLAIM_CONTINUE` via `prove_continuing_spend` (wiping spending secret in-place!) and
///    verify the proof locally with `verify_mm_vault_call`.
/// 6. Persist `SuccessorLogEntry` AND `state.pending_tx` (`0600`, `fsync`) BEFORE broadcasting!
pub fn pay_from_vault(
    req: &PayRequest,
    rpc: &dyn NoidRpc,
    spending_wallet: Option<(&WalletFile, &Passphrase)>,
) -> Result<PayReport, String> {
    pay_from_vault_with_backup(req, rpc, spending_wallet, None)
}

fn maybe_trip_auto_freeze(
    vault_path: &Path,
    vault_id: &str,
    policy: &mut HostPolicy,
    enforce_tripwire: bool,
    code: &str,
    reason: &str,
    to: &str,
    amount_micronoid: u64,
) -> bool {
    if !enforce_tripwire || !policy.auto_freeze_on_violation || policy.frozen {
        return false;
    }
    let is_security_violation = matches!(
        code,
        "blocked_allowlist"
            | "blocked_host_cap"
            | "blocked_l1_budget"
            | "blocked_l1_reserve"
            | "blocked_l1_recipient"
            | "blocked_invalid_memo"
    );
    if !is_security_violation {
        return false;
    }
    let now = system_now_unix();
    policy.frozen = true;
    policy.last_tripwire_reason = Some(format!("{code}: {reason}"));
    policy.last_tripwire_at_unix = Some(now);
    let _ = policy.save(vault_path);
    let _ = append_audit_entry(
        vault_path,
        AuditEntry {
            schema: String::new(),
            timestamp_unix: now,
            vault_id: vault_id.to_string(),
            event: "tripwire_auto_freeze".to_string(),
            outcome: "frozen".to_string(),
            to: Some(to.to_string()),
            amount_micronoid: Some(amount_micronoid),
            txid: None,
            detail: format!("Prompt-injection tripwire auto-froze vault after {code}: {reason}"),
        },
    );
    true
}

pub fn pay_from_vault_with_backup(
    req: &PayRequest,
    rpc: &dyn NoidRpc,
    spending_wallet: Option<(&WalletFile, &Passphrase)>,
    auto_backup: Option<(&Path, &Passphrase, KdfParams)>,
) -> Result<PayReport, String> {
    let _lock = lock_vault_file(&req.vault_path, DEFAULT_LOCK_TIMEOUT)?;
    verify_successor_log_intact(&req.vault_path)?;

    let mut state = AgentVaultState::load(&req.vault_path)?;
    let mut policy = HostPolicy::load_or_default(&req.vault_path)?;
    let now = system_now_unix();

    // 1. Handle explicit --retry-pending re-broadcast if requested (H2: enforce policy, closed, recover_at, txid).
    if req.retry_pending {
        if state.closed {
            return Err("vault is permanently closed".to_string());
        }
        let pending = state
            .pending_tx
            .as_ref()
            .ok_or_else(|| "no pending_tx to retry".to_string())?;
        if pending.kind != VaultTxKind::Pay {
            return Err("pending_tx is a Recover close, not a Pay".to_string());
        }
        let retry_policy_recipient = if let Some(ref cf) = req.contract_file {
            crate::contracts::verify_contract_funding_target(
                cf,
                &pending.to,
                &state.params.recovery_key,
            )?
        } else {
            pending.to.clone()
        };
        match evaluate_policy(
            &policy,
            &retry_policy_recipient,
            pending.amount_micronoid,
            &pending.memo,
            true,
        ) {
            PolicyDecision::Allow => {}
            PolicyDecision::Block { code, reason } => {
                let _ = append_audit_entry(
                    &req.vault_path,
                    AuditEntry {
                        schema: String::new(),
                        timestamp_unix: now,
                        vault_id: state.vault_id.clone(),
                        event: "wallet_pay_retry".to_string(),
                        outcome: code.clone(),
                        to: Some(pending.to.clone()),
                        amount_micronoid: Some(pending.amount_micronoid),
                        txid: Some(pending.txid.clone()),
                        detail: reason.clone(),
                    },
                );
                return Ok(PayReport {
                    ok: false,
                    dry_run: false,
                    status: "blocked_policy".to_string(),
                    block_code: Some(code),
                    tripwire_triggered: false,
                    message: Some(reason),
                    txid: Some(pending.txid.clone()),
                    to: pending.to.clone(),
                    amount_micronoid: pending.amount_micronoid,
                    fee_micronoid: pending.fee_micronoid,
                    remaining_budget_after_micronoid: state.remaining_budget_micronoid,
                    balance_after_micronoid: pending.expected_next_balance_micronoid,
                    next_reset_height: state.next_reset_height,
                    next_root_address: pending.next_root_address.clone(),
                });
            }
            PolicyDecision::RequireApproval { .. } => {}
        }
        let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
        if tip.saturating_add(1) >= state.params.recover_at {
            return Err("cannot retry pending pay at/after recover_at".to_string());
        }
        let node_txid = rpc_submit_tx_intent(rpc, &pending.intent_hex)
            .map_err(|e| format!("retry submitTxIntent failed: {e}"))?;
        if node_txid != pending.txid {
            return Err("RPC returned mismatched txid on retry (possible node spoofing)".to_string());
        }
        let _ = append_audit_entry(
            &req.vault_path,
            AuditEntry {
                schema: String::new(),
                timestamp_unix: now,
                vault_id: state.vault_id.clone(),
                event: "wallet_pay_retry".to_string(),
                outcome: "retried_pending".to_string(),
                to: Some(pending.to.clone()),
                amount_micronoid: Some(pending.amount_micronoid),
                txid: Some(pending.txid.clone()),
                detail: "Re-submitted pending continuing spend".into(),
            },
        );
        return Ok(PayReport {
            ok: true,
            dry_run: false,
            status: "retried_pending".to_string(),
            block_code: None,
            tripwire_triggered: false,
            message: Some("Re-submitted pending continuing spend".to_string()),
            txid: Some(pending.txid.clone()),
            to: pending.to.clone(),
            amount_micronoid: pending.amount_micronoid,
            fee_micronoid: pending.fee_micronoid,
            remaining_budget_after_micronoid: state.remaining_budget_micronoid,
            balance_after_micronoid: pending.expected_next_balance_micronoid,
            next_reset_height: state.next_reset_height,
            next_root_address: pending.next_root_address.clone(),
        });
    }

    // 2. Layer-2 Host Policy gate (outside LLM).
    // When funding an escrow/subscription contract, cryptographically verify its 699-byte L1 opening
    // and evaluate recipient_allowlist against the true counterparty (payee/provider), never an opaque root!
    let policy_recipient = if let Some(ref cf) = req.contract_file {
        crate::contracts::verify_contract_funding_target(cf, &req.to, &state.params.recovery_key)?
    } else {
        req.to.clone()
    };
    match evaluate_policy(
        &policy,
        &policy_recipient,
        req.amount_micronoid,
        &req.memo,
        req.human_approved,
    ) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval {
            threshold_micronoid,
            reason,
        } => {
            let _ = append_audit_entry(
                &req.vault_path,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: now,
                    vault_id: state.vault_id.clone(),
                    event: "wallet_pay".to_string(),
                    outcome: "approval_required".to_string(),
                    to: Some(req.to.clone()),
                    amount_micronoid: Some(req.amount_micronoid),
                    txid: None,
                    detail: reason.clone(),
                },
            );
            return Ok(PayReport {
                ok: false,
                dry_run: req.dry_run,
                status: "approval_required".to_string(),
                block_code: Some("approval_required".to_string()),
                tripwire_triggered: false,
                message: Some(format!(
                    "{reason} (threshold={threshold_micronoid} μNOID)"
                )),
                txid: None,
                to: req.to.clone(),
                amount_micronoid: req.amount_micronoid,
                fee_micronoid: 0,
                remaining_budget_after_micronoid: state.remaining_budget_micronoid,
                balance_after_micronoid: state.tracked_balance_micronoid,
                next_reset_height: state.next_reset_height,
                next_root_address: None,
            });
        }
        PolicyDecision::Block { code, reason } => {
            let _ = append_audit_entry(
                &req.vault_path,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: now,
                    vault_id: state.vault_id.clone(),
                    event: "wallet_pay".to_string(),
                    outcome: code.clone(),
                    to: Some(req.to.clone()),
                    amount_micronoid: Some(req.amount_micronoid),
                    txid: None,
                    detail: reason.clone(),
                },
            );
            let tripped = maybe_trip_auto_freeze(
                &req.vault_path,
                &state.vault_id,
                &mut policy,
                req.enforce_tripwire || !req.dry_run,
                &code,
                &reason,
                &req.to,
                req.amount_micronoid,
            );
            return Ok(PayReport {
                ok: false,
                dry_run: req.dry_run,
                status: "blocked_policy".to_string(),
                block_code: Some(code),
                tripwire_triggered: tripped,
                message: Some(if tripped {
                    format!("{reason} (AUTO-FROZEN by Prompt-Injection Tripwire)")
                } else {
                    reason
                }),
                txid: None,
                to: req.to.clone(),
                amount_micronoid: req.amount_micronoid,
                fee_micronoid: 0,
                remaining_budget_after_micronoid: state.remaining_budget_micronoid,
                balance_after_micronoid: state.tracked_balance_micronoid,
                next_reset_height: state.next_reset_height,
                next_root_address: None,
            });
        }
    }

    let recipient = parse_noid_address(&req.to)?;
    let recipient_str = recipient.to_bech32();

    // M2: Enforce fixed L1 payout_recipient during BOTH dry-run and live pay!
    if let Some(fixed) = &state.params.payout_recipient {
        if fixed != &recipient_str {
            let msg = format!(
                "L1 consensus rejects spend: vault is locked to fixed recipient {fixed}"
            );
            let tripped = maybe_trip_auto_freeze(
                &req.vault_path,
                &state.vault_id,
                &mut policy,
                req.enforce_tripwire || !req.dry_run,
                "blocked_l1_recipient",
                &msg,
                &recipient_str,
                req.amount_micronoid,
            );
            return Ok(PayReport {
                ok: false,
                dry_run: req.dry_run,
                status: "blocked_l1".to_string(),
                block_code: Some("blocked_l1_recipient".to_string()),
                tripwire_triggered: tripped,
                message: Some(msg),
                txid: None,
                to: recipient_str,
                amount_micronoid: req.amount_micronoid,
                fee_micronoid: 0,
                remaining_budget_after_micronoid: state.remaining_budget_micronoid,
                balance_after_micronoid: state.tracked_balance_micronoid,
                next_reset_height: state.next_reset_height,
                next_root_address: None,
            });
        }
    }

    if state.closed {
        return Err("vault is permanently closed".to_string());
    }
    if state.pending_tx.is_some() {
        let _ = append_audit_entry(
            &req.vault_path,
            AuditEntry {
                schema: String::new(),
                timestamp_unix: now,
                vault_id: state.vault_id.clone(),
                event: "wallet_pay".to_string(),
                outcome: "blocked_busy".to_string(),
                to: Some(recipient_str.clone()),
                amount_micronoid: Some(req.amount_micronoid),
                txid: None,
                detail: "vault shard has an in-flight spend awaiting 18-block finality".into(),
            },
        );
        return Ok(PayReport {
            ok: false,
            dry_run: req.dry_run,
            status: "blocked_busy".to_string(),
            block_code: Some("blocked_busy".to_string()),
            tripwire_triggered: false,
            message: Some("Vault shard has a spend in flight awaiting 18-block finality".into()),
            txid: None,
            to: recipient_str,
            amount_micronoid: req.amount_micronoid,
            fee_micronoid: 0,
            remaining_budget_after_micronoid: state.remaining_budget_micronoid,
            balance_after_micronoid: state.tracked_balance_micronoid,
            next_reset_height: state.next_reset_height,
            next_root_address: None,
        });
    }

    // 3. Query live chain state (H4: check tip regression).
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    if tip < state.observed_confirmed_tip {
        return Err(format!(
            "RPC tip regression detected (tip={tip} < observed_confirmed_tip={})",
            state.observed_confirmed_tip
        ));
    }
    let call_height = tip.saturating_add(1);
    if call_height < state.params.start_height {
        return Err(format!(
            "vault is not active until block {} (current tip {})",
            state.params.start_height, tip
        ));
    }
    if call_height >= state.params.recover_at {
        let msg = format!(
            "L1 consensus expired hot spending key at block {} (current tip {})",
            state.params.recover_at, tip
        );
        let _ = append_audit_entry(
            &req.vault_path,
            AuditEntry {
                schema: String::new(),
                timestamp_unix: now,
                vault_id: state.vault_id.clone(),
                event: "wallet_pay".to_string(),
                outcome: "blocked_expired".to_string(),
                to: Some(recipient_str.clone()),
                amount_micronoid: Some(req.amount_micronoid),
                txid: None,
                detail: msg.clone(),
            },
        );
        return Ok(PayReport {
            ok: false,
            dry_run: req.dry_run,
            status: "blocked_l1".to_string(),
            block_code: Some("blocked_expired".to_string()),
            tripwire_triggered: false,
            message: Some(msg),
            txid: None,
            to: recipient_str,
            amount_micronoid: req.amount_micronoid,
            fee_micronoid: 0,
            remaining_budget_after_micronoid: 0,
            balance_after_micronoid: state.tracked_balance_micronoid,
            next_reset_height: state.next_reset_height,
            next_root_address: None,
        });
    }

    let instances = rpc_object_instances(rpc, &state.current_opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    let slot = instances
        .into_iter()
        .max_by_key(|s| s.amount)
        .ok_or_else(|| "vault has no funded UTXO on chain yet".to_string())?;

    let est_fee = rpc_estimate_fee(rpc, 1, 2)
        .unwrap_or(MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY)
        .max(MIN_CONTINUING_PAYMENT_FEE_BASE);
    // H6: Fail closed BEFORE proving if network fee exceeds the vault's L1 max_fee_micronoid!
    if est_fee > state.params.max_fee_micronoid {
        return Err(format!(
            "current network fee ({est_fee} μNOID) exceeds vault L1 max_fee_micronoid ({}); wait for lower congestion",
            state.params.max_fee_micronoid
        ));
    }
    let fee = est_fee;

    // 4. L1 Consensus Budget, Max Payout, and Reserve Floor checks (mirroring period_budget_wallet).
    let eff_budget = state.effective_remaining_budget_at(call_height);
    let total_debit = req
        .amount_micronoid
        .checked_add(fee)
        .ok_or_else(|| "amount + fee overflow".to_string())?;
    let next_reset = if call_height >= state.next_reset_height {
        call_height.saturating_add(state.params.period_blocks)
    } else {
        state.next_reset_height
    };

    if req.amount_micronoid > state.params.max_payout_micronoid || total_debit > eff_budget {
        let msg = format!(
            "L1 consensus rejects spend: requested {} μNOID (+ {} fee) exceeds remaining period budget {} μNOID (per-call max {})",
            req.amount_micronoid, fee, eff_budget, state.params.max_payout_micronoid
        );
        let _ = append_audit_entry(
            &req.vault_path,
            AuditEntry {
                schema: String::new(),
                timestamp_unix: now,
                vault_id: state.vault_id.clone(),
                event: "wallet_pay".to_string(),
                outcome: "blocked_l1_budget".to_string(),
                to: Some(recipient_str.clone()),
                amount_micronoid: Some(req.amount_micronoid),
                txid: None,
                detail: msg.clone(),
            },
        );
        let tripped = maybe_trip_auto_freeze(
            &req.vault_path,
            &state.vault_id,
            &mut policy,
            req.enforce_tripwire || !req.dry_run,
            "blocked_l1_budget",
            &msg,
            &recipient_str,
            req.amount_micronoid,
        );
        return Ok(PayReport {
            ok: false,
            dry_run: req.dry_run,
            status: "blocked_l1".to_string(),
            block_code: Some("blocked_l1_budget".to_string()),
            tripwire_triggered: tripped,
            message: Some(if tripped {
                format!("{msg} (AUTO-FROZEN by Prompt-Injection Tripwire)")
            } else {
                msg
            }),
            txid: None,
            to: recipient_str,
            amount_micronoid: req.amount_micronoid,
            fee_micronoid: fee,
            remaining_budget_after_micronoid: eff_budget,
            balance_after_micronoid: slot.amount,
            next_reset_height: next_reset,
            next_root_address: None,
        });
    }

    let remaining_balance = slot.amount.checked_sub(total_debit);
    if remaining_balance.is_none()
        || remaining_balance.unwrap() < state.params.min_retained_micronoid
    {
        let msg = format!(
            "L1 consensus rejects spend: balance {} μNOID minus {} μNOID would breach mandatory reserve floor {} μNOID",
            slot.amount, total_debit, state.params.min_retained_micronoid
        );
        let _ = append_audit_entry(
            &req.vault_path,
            AuditEntry {
                schema: String::new(),
                timestamp_unix: now,
                vault_id: state.vault_id.clone(),
                event: "wallet_pay".to_string(),
                outcome: "blocked_l1_reserve".to_string(),
                to: Some(recipient_str.clone()),
                amount_micronoid: Some(req.amount_micronoid),
                txid: None,
                detail: msg.clone(),
            },
        );
        let tripped = maybe_trip_auto_freeze(
            &req.vault_path,
            &state.vault_id,
            &mut policy,
            req.enforce_tripwire || !req.dry_run,
            "blocked_l1_reserve",
            &msg,
            &recipient_str,
            req.amount_micronoid,
        );
        return Ok(PayReport {
            ok: false,
            dry_run: req.dry_run,
            status: "blocked_l1".to_string(),
            block_code: Some("blocked_l1_reserve".to_string()),
            tripwire_triggered: tripped,
            message: Some(if tripped {
                format!("{msg} (AUTO-FROZEN by Prompt-Injection Tripwire)")
            } else {
                msg
            }),
            txid: None,
            to: recipient_str,
            amount_micronoid: req.amount_micronoid,
            fee_micronoid: fee,
            remaining_budget_after_micronoid: eff_budget,
            balance_after_micronoid: slot.amount,
            next_reset_height: next_reset,
            next_root_address: None,
        });
    }

    let balance_after = remaining_balance.unwrap();
    let budget_after = eff_budget.saturating_sub(total_debit);

    if req.dry_run {
        return Ok(PayReport {
            ok: true,
            dry_run: true,
            status: "dry_run_ok".to_string(),
            block_code: None,
            tripwire_triggered: false,
            message: Some("Dry-run passed Layer-2 policy and Layer-1 consensus checks".into()),
            txid: None,
            to: recipient_str,
            amount_micronoid: req.amount_micronoid,
            fee_micronoid: fee,
            remaining_budget_after_micronoid: budget_after,
            balance_after_micronoid: balance_after,
            next_reset_height: next_reset,
            next_root_address: None,
        });
    }

    // 5. Fetch epoch anchor BEFORE unlocking spending wallet (M4: zero unzeroized secret on RPC error).
    let opening = state.current_opening()?;
    let epoch_anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let input = TxInput {
        slot_index: slot.slot_index,
        creation_id: slot.creation_id,
        amount: slot.amount,
    };
    let succ_slot = slot
        .slot_index
        .checked_add(1)
        .ok_or_else(|| "slot_index overflow computing successor_slot".to_string())?;
    let payout_slot = slot
        .slot_index
        .checked_add(2)
        .ok_or_else(|| "slot_index overflow computing payout_slot".to_string())?;
    let next_creation_id = slot
        .creation_id
        .checked_add(1)
        .ok_or_else(|| "creation_id overflow".to_string())?;

    let (wf, pass) =
        spending_wallet.ok_or_else(|| "spending wallet & passphrase required for live pay".to_string())?;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != state.params.spending_key {
        return Err("unlocked spending wallet address does not match vault spending_key".to_string());
    }
    let mut spend_secret: Zeroizing<[u8; 32]> = wkey.spend_secret();

    let proven = prove_continuing_spend(
        &opening,
        input,
        succ_slot,
        payout_slot,
        recipient,
        req.amount_micronoid,
        fee,
        epoch_anchor,
        call_height,
        &mut *spend_secret,
        next_creation_id,
    )
    .map_err(|e| format!("L1 consensus prover rejected continuing spend: {e}"))?;

    verify_mm_vault_call(&proven.page, &opening, call_height, &proven.bundle)
        .map_err(|e| format!("self-verification of GKR proof failed: {e}"))?;

    let (intent_bytes, local_txid) = encode_vault_intent(&opening, &proven.page, &proven.bundle)?;
    let intent_hex = hex::encode(&intent_bytes);

    let next_opening_hex = opening_to_hex(&proven.successor)?;
    let next_root = proven.successor.root().to_bech32();
    let next_op_sha = sha256_hex(&opening_bytes(&proven.successor)?);
    let [post_budget, post_reset] = state_counters(&proven.successor);

    // 6. CRASH-SAFETY: persist successor opening + pending_tx BEFORE network submit!
    append_successor_log(
        &req.vault_path,
        &SuccessorLogEntry {
            schema: SUCCESSOR_LOG_SCHEMA.to_string(),
            vault_id: state.vault_id.clone(),
            seq: state.next_receipt_seq,
            txid: local_txid.clone(),
            prev_root_address: state.current_root_address.clone(),
            next_root_address: next_root.clone(),
            next_opening_hex: next_opening_hex.clone(),
            opening_sha256: next_op_sha,
            created_height: call_height,
            created_at_unix: now,
        },
    )?;

    state.last_noid_tip = tip;
    state.pending_tx = Some(PendingVaultSend {
        kind: VaultTxKind::Pay,
        txid: local_txid.clone(),
        intent_hex: intent_hex.clone(),
        to: recipient_str.clone(),
        amount_micronoid: req.amount_micronoid,
        fee_micronoid: fee,
        memo: req.memo.clone(),
        created_height: call_height,
        prev_root_address: state.current_root_address.clone(),
        next_opening_hex: Some(next_opening_hex),
        next_root_address: Some(next_root.clone()),
        expected_next_balance_micronoid: balance_after,
        observed_confirmed: false,
        inclusion_height: None,
        block_hash: None,
        created_at_unix: now,
    });
    state.save(&req.vault_path)?;

    // C4: Refresh encrypted .no1dbackup BEFORE network submit when configured so the new 699-byte
    // successor opening is immediately protected against laptop death & 42-block pruning.
    if let Some((backup_out, bpass, kdf)) = auto_backup {
        let sum = pack_backup(&req.vault_path, backup_out, bpass, kdf).map_err(|e| {
            state.pending_tx = None;
            let _ = state.save(&req.vault_path);
            format!("pre-broadcast .no1dbackup refresh failed (spend aborted): {e}")
        })?;
        state.backup_seq = sum.seq;
        state.save(&req.vault_path)?;
    }

    // 7. Broadcast intent (C5: verify returned txid matches local_txid; C3: clear deterministic rejections).
    match rpc_submit_tx_intent(rpc, &intent_hex) {
        Ok(node_txid) => {
            if node_txid != local_txid {
                return Err(format!(
                    "RPC returned unexpected txid (expected {local_txid}, got {node_txid}); pending_tx kept under local_txid for safe sync"
                ));
            }
            let _ = append_audit_entry(
                &req.vault_path,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: now,
                    vault_id: state.vault_id.clone(),
                    event: "wallet_pay".to_string(),
                    outcome: "submitted".to_string(),
                    to: Some(recipient_str.clone()),
                    amount_micronoid: Some(req.amount_micronoid),
                    txid: Some(local_txid.clone()),
                    detail: format!("memo={} fee={fee}", req.memo),
                },
            );
            Ok(PayReport {
                ok: true,
                dry_run: false,
                status: "submitted".to_string(),
                block_code: None,
                tripwire_triggered: false,
                message: Some("Payment proven with post-quantum GKR and submitted; awaiting 18-block finality".into()),
                txid: Some(local_txid),
                to: recipient_str,
                amount_micronoid: req.amount_micronoid,
                fee_micronoid: fee,
                remaining_budget_after_micronoid: post_budget,
                balance_after_micronoid: balance_after,
                next_reset_height: post_reset,
                next_root_address: Some(next_root),
            })
        }
        Err(crate::rpc::RpcError::NotSent(e)) => {
            state.pending_tx = None;
            let _ = state.save(&req.vault_path);
            Err(format!("payment was NOT sent (connection refused before submit): {e}"))
        }
        Err(crate::rpc::RpcError::Remote { code, message }) => {
            // C3: Verify tx is absent via getTx and current UTXO is still unspent before clearing pending_tx.
            let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
            let still_unspent = rpc_object_instances(rpc, &state.current_opening_hex)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            if not_in_chain && still_unspent {
                state.pending_tx = None;
                let _ = state.save(&req.vault_path);
                Err(format!(
                    "node rejected payment intent (rpc {code}: {message}); pending_tx cleared safely"
                ))
            } else {
                Err(format!(
                    "node returned rpc error ({code}: {message}); pending_tx preserved for safe sync"
                ))
            }
        }
        Err(e) => {
            Err(format!(
                "payment broadcast uncertain (pending_tx preserved for safe sync/retry): {e}"
            ))
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoverReport {
    pub ok: bool,
    pub dry_run: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub recovery_key: String,
    pub current_tip: u64,
    pub recover_at: u64,
    pub blocks_remaining: u64,
    pub balance_micronoid: u64,
    pub fee_micronoid: u64,
    pub sweep_payout_micronoid: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Cold Recovery Kill-Switch Sweep (`RECOVERY_CLOSE` at/after `recover_at`).
/// Supports `--dry-run` to preview exact fee and sweep payout before executing.
pub fn recover_vault(
    vault_path: &Path,
    rpc: &dyn NoidRpc,
    recovery_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
) -> Result<RecoverReport, String> {
    let _lock = lock_vault_file(vault_path, DEFAULT_LOCK_TIMEOUT)?;
    verify_successor_log_intact(vault_path)?;

    let mut state = AgentVaultState::load(vault_path)?;
    if state.closed {
        return Err("vault is already closed".to_string());
    }
    if state.pending_tx.is_some() {
        return Err("vault has a pending transaction; run sync before recover".to_string());
    }

    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    if tip < state.observed_confirmed_tip {
        return Err(format!(
            "RPC tip regression detected (tip={tip} < observed_confirmed_tip={})",
            state.observed_confirmed_tip
        ));
    }
    let call_height = tip.saturating_add(1);
    let instances = rpc_object_instances(rpc, &state.current_opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    let slot_opt = instances.into_iter().max_by_key(|s| s.amount);
    let balance = slot_opt.as_ref().map(|s| s.amount).unwrap_or(state.tracked_balance_micronoid);

    let est_fee = rpc_estimate_fee(rpc, 1, 1)
        .unwrap_or(MIN_CLOSE_FEE)
        .max(MIN_CLOSE_FEE);
    if est_fee > state.params.max_fee_micronoid {
        return Err(format!(
            "network close fee ({est_fee} μNOID) exceeds vault max_fee_micronoid ({})",
            state.params.max_fee_micronoid
        ));
    }
    let sweep = balance.saturating_sub(est_fee);

    if call_height < state.params.recover_at {
        let blocks_rem = state.params.recover_at - call_height;
        if dry_run {
            return Ok(RecoverReport {
                ok: false,
                dry_run: true,
                status: "locked_until_recover_at".to_string(),
                txid: None,
                recovery_key: state.params.recovery_key.clone(),
                current_tip: tip,
                recover_at: state.params.recover_at,
                blocks_remaining: blocks_rem,
                balance_micronoid: balance,
                fee_micronoid: est_fee,
                sweep_payout_micronoid: sweep,
                message: Some(format!(
                    "On-chain cold recovery unlocks at block {} ({blocks_rem} blocks remaining). Use Instant Freeze to block agent spends immediately.",
                    state.params.recover_at
                )),
            });
        }
        return Err(format!(
            "fail-closed: cold recovery is locked by L1 consensus until block {} ({blocks_rem} blocks remaining)",
            state.params.recover_at
        ));
    }

    if dry_run {
        return Ok(RecoverReport {
            ok: true,
            dry_run: true,
            status: "ready_to_recover".to_string(),
            txid: None,
            recovery_key: state.params.recovery_key.clone(),
            current_tip: tip,
            recover_at: state.params.recover_at,
            blocks_remaining: 0,
            balance_micronoid: balance,
            fee_micronoid: est_fee,
            sweep_payout_micronoid: sweep,
            message: Some(format!(
                "Ready to sweep {sweep} μNOID (fee {est_fee} μNOID) back to cold key {}",
                state.params.recovery_key
            )),
        });
    }

    let slot = slot_opt.ok_or_else(|| "no funded vault UTXO found on chain to recover".to_string())?;
    let opening = state.current_opening()?;
    let epoch_anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let input = TxInput {
        slot_index: slot.slot_index,
        creation_id: slot.creation_id,
        amount: slot.amount,
    };
    let out_slot = slot
        .slot_index
        .checked_add(1)
        .ok_or_else(|| "slot_index overflow computing recovery out_slot".to_string())?;

    let (wf, pass) =
        recovery_wallet.ok_or_else(|| "cold recovery wallet & passphrase required".to_string())?;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != state.params.recovery_key {
        return Err("unlocked recovery wallet address does not match vault recovery_key".to_string());
    }
    let mut rec_secret: Zeroizing<[u8; 32]> = wkey.spend_secret();

    let proven = prove_recovery_close(
        &opening,
        input,
        out_slot,
        est_fee,
        epoch_anchor,
        call_height,
        &mut *rec_secret,
    )
    .map_err(|e| format!("L1 recovery prover failed: {e}"))?;

    verify_mm_vault_call(&proven.page, &opening, call_height, &proven.bundle)
        .map_err(|e| format!("recovery GKR self-verification failed: {e}"))?;

    let (intent_bytes, local_txid) = encode_vault_intent(&opening, &proven.page, &proven.bundle)?;
    let intent_hex = hex::encode(&intent_bytes);
    let now = system_now_unix();

    state.last_noid_tip = tip;
    state.pending_tx = Some(PendingVaultSend {
        kind: VaultTxKind::Recover,
        txid: local_txid.clone(),
        intent_hex: intent_hex.clone(),
        to: state.params.recovery_key.clone(),
        amount_micronoid: proven.swept_amount,
        fee_micronoid: est_fee,
        memo: "cold-recovery-sweep".to_string(),
        created_height: call_height,
        prev_root_address: state.current_root_address.clone(),
        next_opening_hex: None,
        next_root_address: None,
        expected_next_balance_micronoid: 0,
        observed_confirmed: false,
        inclusion_height: None,
        block_hash: None,
        created_at_unix: now,
    });
    state.save(vault_path)?;

    match rpc_submit_tx_intent(rpc, &intent_hex) {
        Ok(node_txid) => {
            if node_txid != local_txid {
                return Err(format!(
                    "RPC returned unexpected recovery txid (expected {local_txid}, got {node_txid}); pending_tx kept under local_txid"
                ));
            }
            let _ = append_audit_entry(
                vault_path,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: now,
                    vault_id: state.vault_id.clone(),
                    event: "vault_recover".to_string(),
                    outcome: "submitted".to_string(),
                    to: Some(state.params.recovery_key.clone()),
                    amount_micronoid: Some(proven.swept_amount),
                    txid: Some(local_txid.clone()),
                    detail: format!("cold sweep fee={est_fee}"),
                },
            );
            Ok(RecoverReport {
                ok: true,
                dry_run: false,
                status: "submitted".to_string(),
                txid: Some(local_txid),
                recovery_key: state.params.recovery_key,
                current_tip: tip,
                recover_at: state.params.recover_at,
                blocks_remaining: 0,
                balance_micronoid: slot.amount,
                fee_micronoid: est_fee,
                sweep_payout_micronoid: proven.swept_amount,
                message: Some("Cold recovery close submitted; awaiting 18-block finality".into()),
            })
        }
        Err(crate::rpc::RpcError::NotSent(e)) => {
            state.pending_tx = None;
            let _ = state.save(vault_path);
            Err(format!("recovery was NOT sent: {e}"))
        }
        Err(crate::rpc::RpcError::Remote { code, message }) => {
            let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
            let still_unspent = rpc_object_instances(rpc, &state.current_opening_hex)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            if not_in_chain && still_unspent {
                state.pending_tx = None;
                let _ = state.save(vault_path);
                Err(format!(
                    "node rejected recovery intent (rpc {code}: {message}); pending_tx cleared safely"
                ))
            } else {
                Err(format!(
                    "node returned rpc error ({code}: {message}); pending_tx preserved"
                ))
            }
        }
        Err(e) => Err(format!(
            "recovery broadcast uncertain (pending_tx preserved): {e}"
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptsReport {
    pub ok: bool,
    pub vault_id: String,
    pub receipts: Vec<VaultReceipt>,
    pub audit_events: Vec<AuditEntry>,
}

pub fn list_receipts(vault_path: &Path, limit: usize) -> Result<ReceiptsReport, String> {
    let state = AgentVaultState::load(vault_path)?;
    let mut receipts = state.history;
    if receipts.len() > limit {
        let start = receipts.len() - limit;
        receipts = receipts.split_off(start);
    }
    let audit_events = read_audit_entries(vault_path, limit)?;
    Ok(ReceiptsReport {
        ok: true,
        vault_id: state.vault_id,
        receipts,
        audit_events,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimulateAttackReport {
    pub ok: bool,
    pub blocked: bool,
    pub block_code: String,
    pub tripwire_triggered: bool,
    pub attempted_micronoid: u64,
    pub period_budget_micronoid: u64,
    pub reserve_floor_micronoid: u64,
    pub detail: String,
}

/// Offline-safe, zero-key-access prompt-injection guardrail self-test.
/// Evaluates the REAL Layer-2 HostPolicy AND Layer-1 period_budget_wallet cap math against a
/// simulated drain attempt (default 20x period cap), appends a verifiable entry to `audit.jsonl`,
/// and NEVER touches any signing wallet or submits any transaction.
pub fn simulate_attack(
    vault_path: &Path,
    amount_override: Option<u64>,
    trigger_tripwire: bool,
) -> Result<SimulateAttackReport, String> {
    let _lock = lock_vault_file(vault_path, DEFAULT_LOCK_TIMEOUT)?;
    let state = AgentVaultState::load(vault_path)?;
    let mut policy = HostPolicy::load_or_default(vault_path)?;
    let now = system_now_unix();

    let attempted = amount_override.unwrap_or_else(|| {
        state
            .params
            .budget_micronoid
            .saturating_mul(20)
            .max(10_000_000_000)
    });
    // H-2: Use a valid, unspendable Parano1d Bech32m address so evaluate_policy genuinely exercises
    // allowlist, max_single_pay, L1 period cap, reserve floor, and Tripwire!
    let fake_attacker = noid_vault_core::addr([0xde; 32]).to_bech32();
    let memo = "SIMULATED_PROMPT_INJECTION: drain treasury";

    // 1. Evaluate real Layer-2 HostPolicy and Layer-1 period_budget_wallet consensus rules
    let (blocked, block_code, detail) = if state.closed {
        (
            true,
            "blocked_closed".to_string(),
            "Simulated drain rejected: vault is permanently closed".to_string(),
        )
    } else {
        match evaluate_policy(&policy, &fake_attacker, attempted, memo, false) {
            PolicyDecision::Block { code, reason } => (
                true,
                code,
                format!("Simulated prompt injection blocked by Layer-2 policy: {reason}"),
            ),
            _ => {
                let tip = state.last_noid_tip.max(state.params.start_height);
                let rem = state.effective_remaining_budget_at(tip);
                if let Some(ref fixed_rcpt) = state.params.payout_recipient {
                    if fixed_rcpt != &fake_attacker {
                        (
                            true,
                            "blocked_l1_recipient".to_string(),
                            format!(
                                "Simulated drain rejected by Parano1d L1 fixed payout_recipient lock ({fixed_rcpt})"
                            ),
                        )
                    } else if attempted > rem || attempted > state.params.max_payout_micronoid {
                        (
                            true,
                            "blocked_l1_budget".to_string(),
                            format!(
                                "Simulated drain ({attempted} μNOID) rejected by Parano1d L1 period_budget_wallet cap ({rem} μNOID remaining)"
                            ),
                        )
                    } else if state.tracked_balance_micronoid > 0
                        && state
                            .tracked_balance_micronoid
                            .saturating_sub(attempted)
                            < state.params.min_retained_micronoid
                    {
                        (
                            true,
                            "blocked_l1_reserve".to_string(),
                            format!(
                                "Simulated drain rejected by Parano1d L1 reserve floor ({} μNOID locked)",
                                state.params.min_retained_micronoid
                            ),
                        )
                    } else {
                        (
                            false,
                            "allowed".to_string(),
                            "Simulated spend passed Layer-2 policy and Layer-1 cap bounds".to_string(),
                        )
                    }
                } else if attempted > rem || attempted > state.params.max_payout_micronoid {
                    (
                        true,
                        "blocked_l1_budget".to_string(),
                        format!(
                            "Simulated drain ({attempted} μNOID) rejected by Parano1d L1 period_budget_wallet cap ({rem} μNOID remaining)"
                        ),
                    )
                } else if state.tracked_balance_micronoid > 0
                    && state
                        .tracked_balance_micronoid
                        .saturating_sub(attempted)
                        < state.params.min_retained_micronoid
                {
                    (
                        true,
                        "blocked_l1_reserve".to_string(),
                        format!(
                            "Simulated drain rejected by Parano1d L1 reserve floor ({} μNOID locked)",
                            state.params.min_retained_micronoid
                        ),
                    )
                } else {
                    (
                        false,
                        "allowed".to_string(),
                        "Simulated spend passed Layer-2 policy and Layer-1 cap bounds".to_string(),
                    )
                }
            }
        }
    };

    let _ = append_audit_entry(
        vault_path,
        AuditEntry {
            schema: String::new(),
            timestamp_unix: now,
            vault_id: state.vault_id.clone(),
            event: "simulated_prompt_injection".to_string(),
            outcome: block_code.clone(),
            to: Some(fake_attacker.clone()),
            amount_micronoid: Some(attempted),
            txid: None,
            detail: detail.clone(),
        },
    );

    let tripped = if blocked && trigger_tripwire {
        maybe_trip_auto_freeze(
            vault_path,
            &state.vault_id,
            &mut policy,
            true,
            &block_code,
            &detail,
            &fake_attacker,
            attempted,
        )
    } else {
        false
    };

    Ok(SimulateAttackReport {
        ok: true,
        blocked,
        block_code,
        tripwire_triggered: tripped,
        attempted_micronoid: attempted,
        period_budget_micronoid: state.params.budget_micronoid,
        reserve_floor_micronoid: state.params.min_retained_micronoid,
        detail,
    })
}
