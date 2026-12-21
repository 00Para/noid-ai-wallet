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
    append_audit_entry, evaluate_policy, is_freeze_marker_active, read_audit_entries,
    write_freeze_marker, AuditEntry, HostPolicy, PolicyDecision,
};
use crate::rpc::{
    is_slot_conflict_error, is_tx_canonical, is_tx_final, is_uncertain_remote_error,
    pick_output_slots, rpc_block_count, rpc_epoch_anchor, rpc_estimate_fee, rpc_get_tx,
    rpc_object_instances, rpc_submit_tx_intent, rpc_tx_in_mempool, tx_confirmations, NoidRpc,
    RpcError, MAX_SLOT_CONFLICT_RETRIES,
};
use crate::secret::{sha256_hex, KdfParams, Passphrase, WalletFile};
use crate::store::{
    append_successor_log, decode_vault_opening, opening_bytes, opening_to_hex,
    read_valid_successor_entries_lenient, resolve_past_root_opening, validate_vault_id,
    verify_successor_log_intact, AgentVaultState, PendingVaultSend, SuccessorLogEntry, VaultConfig,
    VaultReceipt, VaultTxKind, SUCCESSOR_LOG_SCHEMA, VAULT_STATE_SCHEMA,
};

pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_PAST_ROOTS_PER_SYNC: usize = 3;
pub const DUST_UTXO_THRESHOLD_MICRONOID: u64 = 100_000;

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
        last_backup_at_unix: None,
        closed: false,
        pending_tx: None,
        past_roots: Vec::new(),
        past_root_scan_cursor: 0,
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
                state.last_backup_at_unix = Some(summary.made_at_unix);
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
pub struct StrandedRootInfo {
    pub root_address: String,
    pub retired_at_height: u64,
    pub balance_micronoid: u64,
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
    pub finality_target: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_confirmations: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_tx: Option<PendingTxStatus>,
    pub policy: HostPolicy,
    pub history_len: usize,
    pub backup_seq: u64,
    pub backup_stale: bool,
    #[serde(default)]
    pub backup_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciled_action: Option<String>,
    #[serde(default)]
    pub stranded_past_balance_micronoid: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stranded_roots: Vec<StrandedRootInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_backup_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recoverable_logged_root: Option<String>,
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
    let stranded_roots: Vec<StrandedRootInfo> = state
        .past_roots
        .iter()
        .filter(|r| r.last_balance_micronoid > 0)
        .map(|r| StrandedRootInfo {
            root_address: r.root_address.clone(),
            retired_at_height: r.retired_at_height,
            balance_micronoid: r.last_balance_micronoid,
        })
        .collect();
    let stranded_past_balance_micronoid: u64 = stranded_roots
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.balance_micronoid));
    let can_recover_now =
        (!state.closed || stranded_past_balance_micronoid > 0) && tip_height >= state.params.recover_at;

    let pending_tx = state.pending_tx.as_ref().map(|p| {
        let confs = match p.inclusion_height {
            Some(inc) if p.observed_confirmed && tip_height >= inc => tip_height - inc + 1,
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
    let pending_confirmations = pending_tx.as_ref().map(|p| p.confirmations);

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
        finality_target: NOID_FINALITY_DEPTH,
        pending_confirmations,
        pending_tx,
        policy: policy.clone(),
        history_len: state.history.len(),
        backup_seq: state.backup_seq,
        backup_stale: state.backup_seq < state.next_receipt_seq,
        backup_refreshed: false,
        last_backup_at: state.last_backup_at_unix,
        backup_error: None,
        reconciled_action,
        stranded_past_balance_micronoid,
        stranded_roots,
        stale_backup_warning: None,
        recoverable_logged_root: None,
    }
}

pub fn offline_vault_status(vault_path: &Path) -> Result<VaultStatusReport, String> {
    let state = AgentVaultState::load(vault_path)?;
    let policy = HostPolicy::load_or_default(vault_path)?;
    let mut rep = build_status_report(&state, &policy, state.last_noid_tip, None);
    if is_freeze_marker_active(vault_path) {
        rep.frozen = true;
    }
    Ok(rep)
}

fn finalize_pending_pay(
    state: &mut AgentVaultState,
    pending: &PendingVaultSend,
    rpc: &dyn NoidRpc,
    inc_h: u64,
    block_hash: String,
    succ_slots: &[crate::rpc::ObjectInstanceSlot],
) -> Result<String, String> {
    let next_hex = pending
        .next_opening_hex
        .clone()
        .ok_or_else(|| "pending Pay missing next_opening_hex".to_string())?;
    let next_op = decode_vault_opening("reconcile.next_opening", &next_hex)?;
    let next_root = next_op.root().to_bech32();
    let [rem_budget, next_reset] = state_counters(&next_op);
    let op_sha = sha256_hex(&opening_bytes(&next_op)?);

    // H-4: Record the retiring root in `past_roots` along with any remaining UTXO balance.
    let old_opening_hex = state.current_opening_hex.clone();
    let old_root_address = state.current_root_address.clone();
    let old_rem_sum: u64 = rpc_object_instances(rpc, &old_opening_hex)
        .map(|v| v.iter().map(|s| s.amount).sum())
        .unwrap_or(0);
    state.record_past_root(&old_opening_hex, old_root_address, inc_h, old_rem_sum)?;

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
        block_hash,
        prev_root_address: pending.prev_root_address.clone(),
        next_root_address: Some(next_root),
        opening_sha256: op_sha,
        finalized_at_unix: system_now_unix(),
    });
    state.pending_tx = None;
    Ok("finalized_pay".to_string())
}

fn finalize_pending_recover(
    state: &mut AgentVaultState,
    pending: &PendingVaultSend,
    inc_h: u64,
    block_hash: String,
    rem_slots: &[crate::rpc::ObjectInstanceSlot],
) -> Result<String, String> {
    let target_opening_hex = pending
        .target_opening_hex
        .as_deref()
        .unwrap_or(&state.current_opening_hex);
    let recovering_current = target_opening_hex == state.current_opening_hex;
    let target_op = decode_vault_opening("reconcile.recover_opening", target_opening_hex)?;
    let op_sha = sha256_hex(&opening_bytes(&target_op)?);
    let rem_sum: u64 = rem_slots.iter().map(|s| s.amount).sum();

    let action = if recovering_current {
        if rem_slots.is_empty() {
            state.closed = true;
            state.tracked_balance_micronoid = 0;
            "finalized_recover".to_string()
        } else {
            state.tracked_balance_micronoid = rem_sum;
            "finalized_partial_recover".to_string()
        }
    } else {
        let target_root = target_op.root().to_bech32();
        if let Some(pr) = state
            .past_roots
            .iter_mut()
            .find(|r| r.root_address == target_root)
        {
            pr.last_balance_micronoid = rem_sum;
        }
        "finalized_past_root_recover".to_string()
    };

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
        block_hash,
        prev_root_address: pending.prev_root_address.clone(),
        next_root_address: None,
        opening_sha256: op_sha,
        finalized_at_unix: system_now_unix(),
    });
    state.pending_tx = None;
    Ok(action)
}

/// Reconcile `state.pending_tx` against `rpc` at `tip`, implementing:
/// - C-2: Real Parano1d `TxInfo` depth calculation (`tip - height + 1`) + canonical block hash check.
/// - H-2: Mempool presence check before clearing any expired pending tx.
/// - H-1: State-based finality reconciliation when `getTx` is pruned (~42 blocks) or absent after 18 blocks.
fn reconcile_pending_tx_in_place(
    vault_path: &Path,
    state: &mut AgentVaultState,
    rpc: &dyn NoidRpc,
    tip: u64,
) -> Result<Option<String>, String> {
    let Some(mut pending) = state.pending_tx.clone() else {
        return Ok(None);
    };

    if let Some(tx_info) = rpc_get_tx(rpc, &pending.txid).map_err(|e| format!("getTx: {e}"))? {
        let canonical =
            is_tx_canonical(rpc, &tx_info).map_err(|e| format!("verify canonical blockHash: {e}"))?;
        if tx_info.confirmed && canonical {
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
                match pending.kind {
                    VaultTxKind::Pay => {
                        let next_hex = pending
                            .next_opening_hex
                            .clone()
                            .ok_or_else(|| "pending Pay missing next_opening_hex".to_string())?;
                        let succ_slots = rpc_object_instances(rpc, &next_hex)
                            .map_err(|e| format!("verify successor on-chain: {e}"))?;
                        if succ_slots.is_empty() {
                            return Err(
                                "refusing to advance opening: pending tx appears confirmed but successor UTXO is absent on-chain"
                                    .to_string(),
                            );
                        }
                        let action =
                            finalize_pending_pay(state, &pending, rpc, inc_h, bh, &succ_slots)?;
                        return Ok(Some(action));
                    }
                    VaultTxKind::Recover => {
                        let target_hex = pending
                            .target_opening_hex
                            .as_deref()
                            .unwrap_or(&state.current_opening_hex)
                            .to_string();
                        let rem_slots = rpc_object_instances(rpc, &target_hex)
                            .map_err(|e| format!("verify recovery closure: {e}"))?;
                        let action =
                            finalize_pending_recover(state, &pending, inc_h, bh, &rem_slots)?;
                        return Ok(Some(action));
                    }
                }
            } else {
                let _ = tx_confirmations(&tx_info, tip);
                state.pending_tx = Some(pending);
                return Ok(Some("awaiting_finality".to_string()));
            }
        } else if tx_info.confirmed && !canonical {
            // C-2: Confirming block hash is NOT on the canonical chain (reorged out!).
            pending.observed_confirmed = false;
            pending.inclusion_height = None;
            pending.block_hash = None;
            state.pending_tx = Some(pending);
            return Ok(Some("reorged_pending".to_string()));
        } else {
            state.pending_tx = Some(pending);
            return Ok(None);
        }
    }

    // `getTx` returned None (never mined, dropped, OR pruned after ~42 blocks).
    let inclusion_finality_ready = pending
        .inclusion_height
        .is_none_or(|inc| tip >= inc.saturating_add(NOID_FINALITY_DEPTH - 1));
    if tip >= pending.created_height.saturating_add(NOID_FINALITY_DEPTH) && inclusion_finality_ready
    {
        // H-2: NEVER clear a pending transaction that is still live in the mempool!
        let in_mempool = rpc_tx_in_mempool(rpc, &pending.txid)
            .map_err(|e| format!("reconcile getMempoolEntry: {e}"))?;
        if in_mempool == Some(true) {
            return Ok(Some("pending_in_mempool".to_string()));
        }

        // H-1: State-based reconciliation when `getTx` is pruned/absent and tx is NOT in mempool.
        let target_hex = pending
            .target_opening_hex
            .as_deref()
            .unwrap_or(&state.current_opening_hex)
            .to_string();
        let cur_slots = rpc_object_instances(rpc, &target_hex)
            .map_err(|e| format!("reconcile current instances: {e}"))?;
        let input_still_live = match (pending.input_slot_index, pending.input_creation_id) {
            (Some(si), Some(cid)) => cur_slots
                .iter()
                .any(|s| s.slot_index == si && s.creation_id == cid),
            _ => !cur_slots.is_empty(),
        };

        match pending.kind {
            VaultTxKind::Pay => {
                let next_hex = pending
                    .next_opening_hex
                    .clone()
                    .ok_or_else(|| "pending Pay missing next_opening_hex".to_string())?;
                let succ_slots = rpc_object_instances(rpc, &next_hex)
                    .map_err(|e| format!("reconcile successor instances: {e}"))?;

                if !input_still_live && !succ_slots.is_empty() {
                    // H-1: Original input was spent AND successor root is funded -> finalized!
                    let inc_h = pending.inclusion_height.unwrap_or(pending.created_height);
                    let bh = pending
                        .block_hash
                        .clone()
                        .unwrap_or_else(|| "pruned".to_string());
                    let action =
                        finalize_pending_pay(state, &pending, rpc, inc_h, bh, &succ_slots)?;
                    return Ok(Some(action));
                }

                if input_still_live && succ_slots.is_empty() {
                    let cleared_txid = pending.txid.clone();
                    state.pending_tx = None;
                    state.tracked_balance_micronoid = cur_slots.iter().map(|s| s.amount).sum();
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
                                "Unmined pending tx absent from mempool past block {}; cleared safely (funds intact)",
                                pending.created_height + NOID_FINALITY_DEPTH
                            ),
                        },
                    );
                    return Ok(Some("cleared_expired_pending".to_string()));
                }
            }
            VaultTxKind::Recover => {
                if !input_still_live || cur_slots.is_empty() {
                    // H-1: Pruned recovery completed on chain -> finalize closure!
                    let inc_h = pending.inclusion_height.unwrap_or(pending.created_height);
                    let bh = pending
                        .block_hash
                        .clone()
                        .unwrap_or_else(|| "pruned".to_string());
                    let action =
                        finalize_pending_recover(state, &pending, inc_h, bh, &cur_slots)?;
                    return Ok(Some(action));
                } else {
                    let cleared_txid = pending.txid.clone();
                    state.pending_tx = None;
                    if target_hex == state.current_opening_hex {
                        state.tracked_balance_micronoid = cur_slots.iter().map(|s| s.amount).sum();
                    }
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
                            detail: "Unmined pending recovery absent from mempool past finality window; cleared safely".into(),
                        },
                    );
                    return Ok(Some("cleared_expired_pending".to_string()));
                }
            }
        }
    }

    Ok(None)
}

/// Sync vault state against live Parano1d RPC, enforcing 18-block finality before advancing
/// successor openings or clearing `pending_tx`.
pub fn sync_vault(
    vault_path: &Path,
    rpc: &dyn NoidRpc,
    auto_backup: Option<(&Path, &Passphrase, KdfParams)>,
) -> Result<VaultStatusReport, String> {
    let _lock = lock_vault_file(vault_path, DEFAULT_LOCK_TIMEOUT)?;
    let succ_entries = verify_successor_log_intact(vault_path)?;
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

    let prev_tracked_balance = state.tracked_balance_micronoid;
    let mut reconciled_action = reconcile_pending_tx_in_place(vault_path, &mut state, rpc, tip)?;
    let mut stale_backup_warning: Option<String> = None;
    let mut recoverable_logged_root: Option<String> = None;

    // Refresh live balance from on-chain object instances when not closed and no in-flight tx.
    if !state.closed && state.pending_tx.is_none() {
        let instances = rpc_object_instances(rpc, &state.current_opening_hex)
            .map_err(|e| format!("getObjectInstances: {e}"))?;
        let sum: u64 = instances.iter().map(|s| s.amount).sum();
        state.tracked_balance_micronoid = sum;

        // M-4: If current root balance is 0 and no pending_tx, check logged successor openings
        // from `.successors.jsonl` on-chain so stale backups or desynced vault files never
        // silently show 0 balance!
        if sum == 0 {
            let initial_op = decode_vault_opening("sync.initial_opening", &state.initial_opening_hex)?;
            let mut adopted = false;
            for entry in succ_entries.iter().rev() {
                if entry.next_opening_hex == state.current_opening_hex {
                    continue;
                }
                let Ok(cand_op) = decode_vault_opening("sync.logged_successor", &entry.next_opening_hex) else {
                    continue;
                };
                if cand_op.program != initial_op.program
                    || cand_op.claim_authority != initial_op.claim_authority
                    || cand_op.recovery_authority != initial_op.recovery_authority
                    || cand_op.deadline != initial_op.deadline
                    || cand_op.claim_recipient != initial_op.claim_recipient
                    || cand_op.recovery_recipient != initial_op.recovery_recipient
                    || cand_op.rules != initial_op.rules
                {
                    continue;
                }
                if let Ok(cand_slots) = rpc_object_instances(rpc, &entry.next_opening_hex) {
                    let cand_sum: u64 = cand_slots.iter().map(|s| s.amount).sum();
                    if cand_sum > 0 {
                        let old_hex = state.current_opening_hex.clone();
                        let old_root = state.current_root_address.clone();
                        state.record_past_root(&old_hex, old_root, tip, 0)?;
                        let [rem_budget, next_reset] = state_counters(&cand_op);
                        let new_root = cand_op.root().to_bech32();
                        state.current_opening_hex = entry.next_opening_hex.clone();
                        state.current_root_address = new_root.clone();
                        state.remaining_budget_micronoid = rem_budget;
                        state.next_reset_height = next_reset;
                        state.tracked_balance_micronoid = cand_sum;
                        recoverable_logged_root = Some(new_root.clone());
                        stale_backup_warning = Some(format!(
                            "Vault state was behind .successors.jsonl; automatically adopted funded successor root {new_root} ({cand_sum} μNOID)"
                        ));
                        reconciled_action = Some("adopted_logged_successor".to_string());
                        adopted = true;
                        break;
                    }
                }
            }
            if !adopted && (prev_tracked_balance > 0 || state.backup_seq > 0 || !succ_entries.is_empty()) {
                stale_backup_warning = Some(
                    "Vault root balance is 0 on-chain; if you restored an older .no1dbackup, restore the most recent .no1dbackup created after your last payment (which contains the latest successor opening)."
                        .to_string(),
                );
            }
        }
    }

    // H-4: Bounded past_roots scanning per sync (<= MAX_PAST_ROOTS_PER_SYNC RPC calls) so
    // vaults with 100+ payments never flood RPC rate limits while still refreshing non-dust
    // funded past roots and ALWAYS reserving >= 1 slot per sync for round-robin discovery
    // across all past_roots (immune to dust DoS and >2 funded past roots starving cursor).
    let past_len = state.past_roots.len();
    if past_len > 0 {
        let initial_op =
            decode_vault_opening("sync.past_roots.initial", &state.initial_opening_hex)?;
        let dust_threshold = DUST_UTXO_THRESHOLD_MICRONOID.max(state.params.max_fee_micronoid);
        let max_priority_funded = MAX_PAST_ROOTS_PER_SYNC.saturating_sub(1);
        let start = state.past_root_scan_cursor % past_len;
        let mut checked_indices: Vec<usize> = Vec::with_capacity(MAX_PAST_ROOTS_PER_SYNC);
        let funded_indices: Vec<usize> = (0..past_len)
            .filter(|&idx| state.past_roots[idx].last_balance_micronoid > dust_threshold)
            .collect();

        // Re-check non-dust funded past roots first (at most MAX_PAST_ROOTS_PER_SYNC - 1 per sync,
        // rotating cleanly across funded_indices when more than 2 are funded).
        if !funded_indices.is_empty() && max_priority_funded > 0 {
            let funded_start = start % funded_indices.len();
            for offset in 0..funded_indices.len().min(max_priority_funded) {
                let idx = funded_indices[(funded_start + offset) % funded_indices.len()];
                if let Ok(op) = resolve_past_root_opening(&initial_op, &state.past_roots[idx]) {
                    if let Ok(oh) = opening_to_hex(&op) {
                        if let Ok(slots) = rpc_object_instances(rpc, &oh) {
                            state.past_roots[idx].last_balance_micronoid =
                                slots.iter().map(|s| s.amount).sum();
                        }
                    }
                }
                checked_indices.push(idx);
            }
        }

        // Spend remaining budget (strictly >= 1 slot whenever past_len > checked_indices.len())
        // advancing the round-robin cursor across ALL past_roots (including dust roots).
        let mut next_cursor = (start + 1) % past_len;
        let mut scanned_rr = false;
        for offset in 0..past_len {
            if checked_indices.len() >= MAX_PAST_ROOTS_PER_SYNC {
                break;
            }
            let idx = (start + offset) % past_len;
            if checked_indices.contains(&idx) {
                continue;
            }
            if let Ok(op) = resolve_past_root_opening(&initial_op, &state.past_roots[idx]) {
                if let Ok(oh) = opening_to_hex(&op) {
                    if let Ok(slots) = rpc_object_instances(rpc, &oh) {
                        state.past_roots[idx].last_balance_micronoid =
                            slots.iter().map(|s| s.amount).sum();
                    }
                }
            }
            checked_indices.push(idx);
            next_cursor = (idx + 1) % past_len;
            scanned_rr = true;
        }
        if !scanned_rr {
            next_cursor = (start + 1) % past_len;
        }
        state.past_root_scan_cursor = next_cursor;
    } else {
        state.past_root_scan_cursor = 0;
    }

    state.compact_past_roots()?;
    state.save(vault_path)?;

    let mut backup_error: Option<String> = None;
    let mut backup_refreshed = false;
    if let Some((backup_out, pass, kdf)) = auto_backup {
        let needs_refresh = state.backup_seq < state.next_receipt_seq
            || reconciled_action.as_deref() == Some("finalized_pay")
            || reconciled_action.as_deref() == Some("finalized_recover")
            || reconciled_action.as_deref() == Some("adopted_logged_successor");
        if needs_refresh {
            match pack_backup(vault_path, backup_out, pass, kdf) {
                Ok(b) => {
                    state.backup_seq = b.seq;
                    state.last_backup_at_unix = Some(b.made_at_unix);
                    state.save(vault_path)?;
                    backup_refreshed = true;
                }
                Err(e) => {
                    backup_error = Some(format!(".no1dbackup auto-refresh failed: {e}"));
                }
            }
        }
    }

    let mut report = build_status_report(&state, &policy, tip, reconciled_action);
    if is_freeze_marker_active(vault_path) {
        report.frozen = true;
    }
    report.backup_error = backup_error;
    report.backup_refreshed = backup_refreshed;
    report.stale_backup_warning = stale_backup_warning;
    report.recoverable_logged_root = recoverable_logged_root;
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
    /// H-4: Must be explicitly set (`--allow-multi-utxo`) to spend when the vault root holds >1
    /// live UTXO (otherwise the wallet refuses so additional deposits are not stranded).
    pub allow_multi_utxo: bool,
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
    #[serde(default)]
    pub backup_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<u64>,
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
    let _ = write_freeze_marker(vault_path);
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
    // M-1: Honor lock-free freeze marker immediately even before policy.json is updated.
    if is_freeze_marker_active(&req.vault_path) {
        policy.frozen = true;
    }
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
                    backup_refreshed: false,
                    last_backup_at: state.last_backup_at_unix,
                });
            }
            PolicyDecision::RequireApproval { .. } => {}
        }
        let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
        if tip.saturating_add(1) >= state.params.recover_at {
            return Err("cannot retry pending pay at/after recover_at".to_string());
        }
        // M-1: Check lock-free freeze marker immediately before re-broadcast!
        if is_freeze_marker_active(&req.vault_path) {
            return Err("vault was frozen before retry broadcast; retry aborted".to_string());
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
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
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
                backup_refreshed: false,
                last_backup_at: state.last_backup_at_unix,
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
                backup_refreshed: false,
                last_backup_at: state.last_backup_at_unix,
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
                backup_refreshed: false,
                last_backup_at: state.last_backup_at_unix,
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
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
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
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
        });
    }

    let instances = rpc_object_instances(rpc, &state.current_opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    let Some((largest_idx, _)) = instances
        .iter()
        .enumerate()
        .max_by_key(|(_, s)| s.amount)
    else {
        return Err("vault has no funded UTXO on chain yet".to_string());
    };
    // H-4: Refuse spending when > 1 significant live UTXO sits at the current root unless
    // explicitly confirmed via `--allow-multi-utxo` or `policy.allow_multi_utxo`, so additional
    // deposits are never silently stranded — while ignoring dust UTXOs (<= 0.1 NOID / max_fee)
    // so an attacker sending 1 μNOID dust can never DoS the agent!
    let dust_threshold = DUST_UTXO_THRESHOLD_MICRONOID.max(state.params.max_fee_micronoid);
    let significant_secondary: Vec<&crate::rpc::ObjectInstanceSlot> = instances
        .iter()
        .enumerate()
        .filter(|(idx, s)| *idx != largest_idx && s.amount > dust_threshold)
        .map(|(_, s)| s)
        .collect();
    if !significant_secondary.is_empty() && !(req.allow_multi_utxo || policy.allow_multi_utxo) {
        let total: u64 = instances.iter().map(|s| s.amount).sum();
        let largest = instances[largest_idx].amount;
        let stranded: u64 = significant_secondary.iter().map(|s| s.amount).sum();
        return Err(format!(
            "refusing spend: vault root holds {} live UTXOs ({} μNOID total); spending only consumes the largest UTXO ({} μNOID) and would strand {} μNOID at the old root until cold recovery at block {}. Vault deposit addresses are single-use. Pass --allow-multi-utxo or enable policy allow_multi_utxo to explicitly confirm.",
            instances.len(),
            total,
            largest,
            stranded,
            state.params.recover_at
        ));
    }
    let slot = instances.into_iter().nth(largest_idx).unwrap();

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
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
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
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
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
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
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

    // C-3: Non-adjacent empty output slot allocation with up to 6 automatic retries on slot conflict.
    let mut exclude_slots: Vec<u32> = Vec::new();
    for attempt in 0..MAX_SLOT_CONFLICT_RETRIES {
        // M-1: Check freeze marker before proving on each attempt.
        if is_freeze_marker_active(&req.vault_path) {
            return Err("vault was frozen before proving; payment aborted".to_string());
        }
        let picked = pick_output_slots(rpc, 2, slot.slot_index, &exclude_slots, attempt)?;
        let succ_slot = picked[0];
        let payout_slot = picked[1];

        let mut spend_secret: Zeroizing<[u8; 32]> = wkey.spend_secret();
        let proven = prove_continuing_spend(
            &opening,
            input.clone(),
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

        // M-1: Check lock-free freeze marker right after proving (before writing successor log or backup).
        if is_freeze_marker_active(&req.vault_path) {
            let _ = append_audit_entry(
                &req.vault_path,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: system_now_unix(),
                    vault_id: state.vault_id.clone(),
                    event: "wallet_pay".to_string(),
                    outcome: "blocked_frozen_before_broadcast".to_string(),
                    to: Some(recipient_str.clone()),
                    amount_micronoid: Some(req.amount_micronoid),
                    txid: None,
                    detail: "Vault freeze marker detected after proving; aborted before committing successor log or broadcast"
                        .to_string(),
                },
            );
            return Err(
                "vault was frozen before broadcast; payment aborted before committing successor log"
                    .to_string(),
            );
        }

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
            input_slot_index: Some(slot.slot_index),
            input_creation_id: Some(slot.creation_id),
            target_opening_hex: None,
        });
        state.save(&req.vault_path)?;

        // Refresh encrypted .no1dbackup BEFORE network submit when configured so the new 699-byte
        // successor opening is immediately protected against disk loss & 42-block pruning.
        let mut backup_refreshed = false;
        if let Some((backup_out, bpass, kdf)) = auto_backup {
            let sum = pack_backup(&req.vault_path, backup_out, bpass, kdf).map_err(|e| {
                state.pending_tx = None;
                let _ = state.save(&req.vault_path);
                format!("pre-broadcast .no1dbackup refresh failed (spend aborted): {e}")
            })?;
            state.backup_seq = sum.seq;
            state.last_backup_at_unix = Some(sum.made_at_unix);
            state.save(&req.vault_path)?;
            backup_refreshed = true;
        }

        // M-1: Check lock-free freeze marker IMMEDIATELY BEFORE broadcast (after proving completes)!
        // If frozen during proving, abort BEFORE putting bytes on the wire and clear uncommitted pending_tx.
        if is_freeze_marker_active(&req.vault_path) {
            state.pending_tx = None;
            let _ = state.save(&req.vault_path);
            let _ = append_audit_entry(
                &req.vault_path,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: system_now_unix(),
                    vault_id: state.vault_id.clone(),
                    event: "wallet_pay".to_string(),
                    outcome: "blocked_frozen_before_broadcast".to_string(),
                    to: Some(recipient_str.clone()),
                    amount_micronoid: Some(req.amount_micronoid),
                    txid: Some(local_txid),
                    detail: "Vault freeze marker detected after proving; aborted BEFORE broadcast"
                        .to_string(),
                },
            );
            return Err(
                "vault was frozen before broadcast; payment aborted and uncommitted pending_tx cleared"
                    .to_string(),
            );
        }

        // 7. Broadcast intent (verify returned txid matches local_txid; H-2 mempool safety; C-3 retry).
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
                return Ok(PayReport {
                    ok: true,
                    dry_run: false,
                    status: "submitted".to_string(),
                    block_code: None,
                    tripwire_triggered: false,
                    message: Some(
                        "Payment proven with post-quantum GKR and submitted; awaiting 18-block finality"
                            .into(),
                    ),
                    txid: Some(local_txid),
                    to: recipient_str,
                    amount_micronoid: req.amount_micronoid,
                    fee_micronoid: fee,
                    remaining_budget_after_micronoid: post_budget,
                    balance_after_micronoid: balance_after,
                    next_reset_height: post_reset,
                    next_root_address: Some(next_root),
                    backup_refreshed,
                    last_backup_at: state.last_backup_at_unix,
                });
            }
            Err(RpcError::NotSent(e)) => {
                state.pending_tx = None;
                let _ = state.save(&req.vault_path);
                return Err(format!(
                    "payment was NOT sent (connection refused before submit): {e}"
                ));
            }
            Err(RpcError::Remote { code, message }) => {
                // H-2: Treat proxy/upstream/unavailable/timeout errors OR presence in mempool as
                // UNCERTAIN and ALWAYS preserve `pending_tx`!
                let uncertain = is_uncertain_remote_error(code, &message);
                let in_mempool = match rpc_tx_in_mempool(rpc, &local_txid) {
                    Ok(Some(true)) => true,
                    Ok(Some(false)) | Ok(None) => false,
                    Err(_) => true,
                };
                if uncertain || in_mempool {
                    return Err(format!(
                        "payment broadcast uncertain (rpc {code}: {message}); pending_tx preserved for safe sync"
                    ));
                }
                let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
                let still_unspent = rpc_object_instances(rpc, &state.current_opening_hex)
                    .map(|v| {
                        v.iter().any(|s| {
                            s.slot_index == slot.slot_index && s.creation_id == slot.creation_id
                        })
                    })
                    .unwrap_or(false);
                if not_in_chain && still_unspent {
                    state.pending_tx = None;
                    let _ = state.save(&req.vault_path);
                    if is_slot_conflict_error(&message) && attempt + 1 < MAX_SLOT_CONFLICT_RETRIES {
                        exclude_slots.push(succ_slot);
                        exclude_slots.push(payout_slot);
                        continue;
                    }
                    return Err(format!(
                        "node rejected payment intent (rpc {code}: {message}); pending_tx cleared safely"
                    ));
                } else {
                    return Err(format!(
                        "node returned rpc error ({code}: {message}); pending_tx preserved for safe sync"
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "payment broadcast uncertain (pending_tx preserved for safe sync/retry): {e}"
                ));
            }
        }
    }
    Err("payment failed after exhausting output slot retries".to_string())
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_root_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub backup_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<u64>,
}

/// Cold Recovery Kill-Switch Sweep (`RECOVERY_CLOSE` at/after `recover_at`).
/// Supports `--dry-run` to preview exact fee and sweep payout before executing.
pub fn recover_vault(
    vault_path: &Path,
    rpc: &dyn NoidRpc,
    recovery_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
) -> Result<RecoverReport, String> {
    recover_vault_with_options(vault_path, rpc, recovery_wallet, dry_run, None, None)
}

/// Extended Cold Recovery supporting `--root-address` (H-4 past roots), pre-broadcast `.no1dbackup`
/// refresh, automatic pending reconciliation (H-1), and torn-log resilience (M-5).
pub fn recover_vault_with_options(
    vault_path: &Path,
    rpc: &dyn NoidRpc,
    recovery_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
    target_root_address: Option<&str>,
    auto_backup: Option<(&Path, &Passphrase, KdfParams)>,
) -> Result<RecoverReport, String> {
    let _lock = lock_vault_file(vault_path, DEFAULT_LOCK_TIMEOUT)?;
    // M-5: Never let a damaged/torn `.successors.jsonl` block cold recovery!
    let (valid_succ_entries, log_damage_warning) = read_valid_successor_entries_lenient(vault_path);
    let mut warnings: Vec<String> = Vec::new();
    if let Some(dmg) = log_damage_warning {
        warnings.push(format!(
            "Successor log damaged ({dmg}); continuing cold recovery using vault opening (run `repair-log` to quarantine damaged trailing bytes)"
        ));
    }

    let mut state = AgentVaultState::load(vault_path)?;
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    if tip < state.observed_confirmed_tip {
        return Err(format!(
            "RPC tip regression detected (tip={tip} < observed_confirmed_tip={})",
            state.observed_confirmed_tip
        ));
    }
    state.last_noid_tip = tip;

    // H-1: Reconcile any pending transaction FIRST instead of blindly refusing cold recovery!
    if state.pending_tx.is_some() {
        let _ = reconcile_pending_tx_in_place(vault_path, &mut state, rpc, tip)?;
        state.save(vault_path)?;
    }

    if state
        .pending_tx
        .as_ref()
        .is_some_and(|p| p.kind == VaultTxKind::Recover)
    {
        return Err(
            "vault already has a recovery transaction in flight; run sync to check finality"
                .to_string(),
        );
    }

    let call_height = tip.saturating_add(1);
    let initial_op = decode_vault_opening("recover.initial_opening", &state.initial_opening_hex)?;

    // Build ordered candidate (opening_hex, root_address) list across current root, pending
    // successor, past_roots (H-4), initial root, and valid logged successors.
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut push_candidate = |hex_str: &str, root: &str| {
        if !candidates.iter().any(|(_, r)| r == root) {
            candidates.push((hex_str.to_string(), root.to_string()));
        }
    };
    push_candidate(&state.current_opening_hex, &state.current_root_address);
    if let Some(ref pend) = state.pending_tx {
        if let (Some(nh), Some(nr)) = (&pend.next_opening_hex, &pend.next_root_address) {
            push_candidate(nh, nr);
        }
    }
    for pr in &state.past_roots {
        if let Ok(op) = resolve_past_root_opening(&initial_op, pr) {
            if let Ok(oh) = opening_to_hex(&op) {
                push_candidate(&oh, &pr.root_address);
            }
        }
    }
    push_candidate(&state.initial_opening_hex, &state.initial_root_address);
    for entry in valid_succ_entries.iter().rev() {
        if let Ok(op) = decode_vault_opening("recover.logged_succ", &entry.next_opening_hex) {
            if op.program == initial_op.program
                && op.claim_authority == initial_op.claim_authority
                && op.recovery_authority == initial_op.recovery_authority
                && op.deadline == initial_op.deadline
                && op.claim_recipient == initial_op.claim_recipient
                && op.recovery_recipient == initial_op.recovery_recipient
                && op.rules == initial_op.rules
            {
                push_candidate(&entry.next_opening_hex, &entry.next_root_address);
            }
        }
    }

    let est_fee = rpc_estimate_fee(rpc, 1, 1)
        .unwrap_or(MIN_CLOSE_FEE)
        .max(MIN_CLOSE_FEE);

    let (chosen_opening_hex, chosen_root, slot_opt) = if let Some(req_root) = target_root_address {
        let (oh, r) = candidates
            .iter()
            .find(|(_, r)| r == req_root)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "requested --root-address {req_root} not found in vault current, past_roots, or successor log"
                )
            })?;
        let instances = rpc_object_instances(rpc, &oh)
            .map_err(|e| format!("getObjectInstances({r}): {e}"))?;
        let slot_opt = instances.into_iter().max_by_key(|s| s.amount);
        (oh, r, slot_opt)
    } else {
        // Default cold recovery: check current root first; if it has no spendable UTXO
        // (> est_fee), scan fallback candidates (pending successor, past_roots, initial,
        // logged successors), skipping any root whose largest UTXO is dust (<= est_fee),
        // and pick the candidate with the largest spendable balance strictly > est_fee.
        let (cur_oh, cur_r) = &candidates[0];
        let cur_instances = rpc_object_instances(rpc, cur_oh)
            .map_err(|e| format!("getObjectInstances({cur_r}): {e}"))?;
        if let Some(cur_slot) = cur_instances
            .into_iter()
            .max_by_key(|s| s.amount)
            .filter(|s| s.amount > est_fee)
        {
            (cur_oh.clone(), cur_r.clone(), Some(cur_slot))
        } else {
            let mut best: Option<(String, String, crate::rpc::ObjectInstanceSlot)> = None;
            for (oh, r) in &candidates[1..] {
                let instances = rpc_object_instances(rpc, oh)
                    .map_err(|e| format!("getObjectInstances({r}): {e}"))?;
                if let Some(slot) = instances
                    .into_iter()
                    .max_by_key(|s| s.amount)
                    .filter(|s| s.amount > est_fee)
                {
                    if best.as_ref().is_none_or(|(_, _, b)| slot.amount > b.amount) {
                        best = Some((oh.clone(), r.clone(), slot));
                    }
                }
            }
            match best {
                Some((oh, r, slot)) => (oh, r, Some(slot)),
                None => (
                    state.current_opening_hex.clone(),
                    state.current_root_address.clone(),
                    None,
                ),
            }
        }
    };

    if state.closed && slot_opt.is_none() {
        return Err("vault is already closed".to_string());
    }

    // If a non-Recover pending_tx is still genuinely unfinalized (< 18 blocks) and we haven't
    // reached recover_at yet, surface clear status; once at recover_at, allow sweeping whichever
    // root holds the live UTXO on chain!
    if state.pending_tx.is_some() && call_height < state.params.recover_at && !dry_run {
        return Err("vault has a pending transaction; run sync before recover".to_string());
    }

    let balance = slot_opt
        .as_ref()
        .map(|s| s.amount)
        .unwrap_or(state.tracked_balance_micronoid);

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
                recovered_root_address: Some(chosen_root),
                warnings,
                backup_refreshed: false,
                last_backup_at: state.last_backup_at_unix,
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
                "Ready to sweep {sweep} μNOID (fee {est_fee} μNOID) from {chosen_root} back to cold key {}",
                state.params.recovery_key
            )),
            recovered_root_address: Some(chosen_root),
            warnings,
            backup_refreshed: false,
            last_backup_at: state.last_backup_at_unix,
        });
    }

    let slot = slot_opt.ok_or_else(|| "no funded vault UTXO found on chain to recover".to_string())?;
    let opening = decode_vault_opening("recover.target_opening", &chosen_opening_hex)?;
    let epoch_anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let input = TxInput {
        slot_index: slot.slot_index,
        creation_id: slot.creation_id,
        amount: slot.amount,
    };

    let (wf, pass) =
        recovery_wallet.ok_or_else(|| "cold recovery wallet & passphrase required".to_string())?;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != state.params.recovery_key {
        return Err("unlocked recovery wallet address does not match vault recovery_key".to_string());
    }

    let target_opening_override = if chosen_opening_hex != state.current_opening_hex {
        Some(chosen_opening_hex.clone())
    } else {
        None
    };

    // C-3: Non-adjacent empty output slot allocation with up to 6 automatic retries on slot conflict.
    let mut exclude_slots: Vec<u32> = Vec::new();
    for attempt in 0..MAX_SLOT_CONFLICT_RETRIES {
        let picked = pick_output_slots(rpc, 1, slot.slot_index, &exclude_slots, attempt)?;
        let out_slot = picked[0];

        let mut rec_secret: Zeroizing<[u8; 32]> = wkey.spend_secret();
        let proven = prove_recovery_close(
            &opening,
            input.clone(),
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
            prev_root_address: chosen_root.clone(),
            next_opening_hex: None,
            next_root_address: None,
            expected_next_balance_micronoid: 0,
            observed_confirmed: false,
            inclusion_height: None,
            block_hash: None,
            created_at_unix: now,
            input_slot_index: Some(slot.slot_index),
            input_creation_id: Some(slot.creation_id),
            target_opening_hex: target_opening_override.clone(),
        });
        state.save(vault_path)?;

        // Refresh encrypted .no1dbackup BEFORE broadcast when configured.
        // Cold recovery sweeps funds directly to the owner's cold address and must NEVER be
        // blocked by backup size caps, >256 contract files, or damaged contract/log files.
        let mut backup_refreshed = false;
        if let Some((backup_out, bpass, kdf)) = auto_backup {
            match pack_backup(vault_path, backup_out, bpass, kdf) {
                Ok(sum) => {
                    state.backup_seq = sum.seq;
                    state.last_backup_at_unix = Some(sum.made_at_unix);
                    state.save(vault_path)?;
                    backup_refreshed = true;
                }
                Err(e) => {
                    let warn_msg = format!(
                        "pre-broadcast .no1dbackup refresh skipped during cold recovery: {e}"
                    );
                    if !warnings.iter().any(|w| w == &warn_msg) {
                        warnings.push(warn_msg);
                    }
                    backup_refreshed = false;
                }
            }
        }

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
                        detail: format!("cold sweep root={chosen_root} fee={est_fee}"),
                    },
                );
                return Ok(RecoverReport {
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
                    message: Some(
                        "Cold recovery close submitted; awaiting 18-block finality".into(),
                    ),
                    recovered_root_address: Some(chosen_root),
                    warnings,
                    backup_refreshed,
                    last_backup_at: state.last_backup_at_unix,
                });
            }
            Err(RpcError::NotSent(e)) => {
                state.pending_tx = None;
                let _ = state.save(vault_path);
                return Err(format!("recovery was NOT sent: {e}"));
            }
            Err(RpcError::Remote { code, message }) => {
                let uncertain = is_uncertain_remote_error(code, &message);
                let in_mempool = match rpc_tx_in_mempool(rpc, &local_txid) {
                    Ok(Some(true)) => true,
                    Ok(Some(false)) | Ok(None) => false,
                    Err(_) => true,
                };
                if uncertain || in_mempool {
                    return Err(format!(
                        "recovery broadcast uncertain (rpc {code}: {message}); pending_tx preserved"
                    ));
                }
                let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
                let still_unspent = rpc_object_instances(rpc, &chosen_opening_hex)
                    .map(|v| {
                        v.iter().any(|s| {
                            s.slot_index == slot.slot_index && s.creation_id == slot.creation_id
                        })
                    })
                    .unwrap_or(false);
                if not_in_chain && still_unspent {
                    state.pending_tx = None;
                    let _ = state.save(vault_path);
                    if is_slot_conflict_error(&message) && attempt + 1 < MAX_SLOT_CONFLICT_RETRIES {
                        exclude_slots.push(out_slot);
                        continue;
                    }
                    return Err(format!(
                        "node rejected recovery intent (rpc {code}: {message}); pending_tx cleared safely"
                    ));
                } else {
                    return Err(format!(
                        "node returned rpc error ({code}: {message}); pending_tx preserved"
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "recovery broadcast uncertain (pending_tx preserved): {e}"
                ));
            }
        }
    }
    Err("cold recovery failed after exhausting output slot retries".to_string())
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
