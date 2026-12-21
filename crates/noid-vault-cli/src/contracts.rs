//! Crash-safe CLI stores & lifecycle operations for Parano1d L1:
//! 1. AI Agent Escrow (`refundable_payment`) — `escrow create | status | claim | refund`
//! 2. Consensus Subscriptions (`recurring_payment`) — `sub create | status | pull | cancel`
//!
//! Both persist 699-byte `ObjectOpening`s in `0600` atomic JSON files (with `VaultLock` & optional
//! mandatory `.no1dbackup` archive) and verify `local_txid` + 18-block finality.

use std::path::{Path, PathBuf};

use noid_tx::experimental_object::ObjectOpening;
use noid_tx::TxInput;
use noid_vault_core::{
    build_escrow, build_subscription, check_escrow_opening, check_subscription_opening,
    derive_subscription_successor, encode_vault_intent, parse_noid_address, prove_escrow_claim,
    prove_escrow_refund, prove_subscription_cancel, prove_subscription_pull, subscription_counters,
    EscrowParams, EscrowSanityReport, SubscriptionParams, SubscriptionSanityReport, MIN_CLOSE_FEE,
    MIN_CONTINUING_PAYMENT_FEE_BASE, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
    MM_VAULT_OPENING_BYTES, NOID_FINALITY_DEPTH,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::backup::pack_backup;
use crate::engine::DEFAULT_LOCK_TIMEOUT;
use crate::fs_hardening::{
    lock_vault_file, read_regular_file_bounded, system_now_unix, validate_canonical_lower_hex,
    write_atomic_0600,
};
use crate::rpc::{
    is_slot_conflict_error, is_tx_canonical, is_tx_final, is_uncertain_remote_error,
    pick_output_slots, rpc_block_count, rpc_epoch_anchor, rpc_estimate_fee, rpc_get_tx,
    rpc_object_instances, rpc_submit_tx_intent, rpc_tx_in_mempool, tx_confirmations, NoidRpc,
    RpcError, MAX_SLOT_CONFLICT_RETRIES,
};
use crate::secret::{sha256_hex, KdfParams, Passphrase, WalletFile};
use crate::store::{validate_vault_id, AgentVaultState, MAX_VAULT_STATE_FILE_BYTES};

pub const ESCROW_STATE_SCHEMA: &str = "no1d-agent-escrow-v1";
pub const SUB_STATE_SCHEMA: &str = "no1d-agent-subscription-v1";
const MAX_SUB_SCAN_PROBES: usize = 60;
const MAX_SUB_SCAN_K: u64 = 384;

/// Optional vault backup configuration `(vault_path, backup_out, passphrase, kdf_params)` for
/// pre-broadcast / post-create `.no1dbackup` refresh on contract mutations.
pub type ContractBackupConfig<'a> = (&'a Path, &'a Path, &'a Passphrase, KdfParams);

fn refresh_vault_backup_for_contract(cfg: ContractBackupConfig<'_>) -> Result<u64, String> {
    let (vault_path, backup_out, pass, kdf) = cfg;
    let _vlock = lock_vault_file(vault_path, DEFAULT_LOCK_TIMEOUT)?;
    let sum = pack_backup(vault_path, backup_out, pass, kdf)?;
    let mut vst = AgentVaultState::load(vault_path)?;
    vst.backup_seq = sum.seq;
    vst.last_backup_at_unix = Some(sum.made_at_unix);
    vst.save(vault_path)?;
    Ok(sum.made_at_unix)
}

fn checked_slot_sum(slots: &[crate::rpc::ObjectInstanceSlot]) -> Result<u64, String> {
    slots
        .iter()
        .try_fold(0u64, |acc, s| acc.checked_add(s.amount))
        .ok_or_else(|| "RPC object slot balance sum overflowed u64".to_string())
}

fn verify_subscription_invariance(cur: &ObjectOpening, expected: &ObjectOpening) -> Result<(), String> {
    if cur.program != expected.program
        || cur.claim_authority != expected.claim_authority
        || cur.recovery_authority != expected.recovery_authority
        || cur.claim_recipient != expected.claim_recipient
        || cur.recovery_recipient != expected.recovery_recipient
        || cur.deadline != expected.deadline
        || cur.rules != expected.rules
    {
        return Err(
            "subscription current_opening_hex immutable fields do not match canonical template"
                .to_string(),
        );
    }
    Ok(())
}

impl PendingContractTx {
    pub fn validate(
        &self,
        allowed_actions: &[&str],
        require_next_for: Option<&str>,
    ) -> Result<(), String> {
        if !allowed_actions.contains(&self.action.as_str()) {
            return Err(format!("invalid pending contract action '{}'", self.action));
        }
        validate_canonical_lower_hex("pending_tx.txid", &self.txid, 32)?;
        if self.intent_hex.is_empty()
            || self.intent_hex.len() % 2 != 0
            || !self
                .intent_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("pending_tx.intent_hex must be non-empty canonical lowercase hex".to_string());
        }
        if let Some(req_action) = require_next_for {
            if self.action == req_action && self.next_opening_hex.is_none() {
                return Err(format!(
                    "pending_tx with action '{req_action}' must include next_opening_hex"
                ));
            }
        }
        if let Some(ref nh) = self.next_opening_hex {
            let raw = validate_canonical_lower_hex(
                "pending_tx.next_opening_hex",
                nh,
                MM_VAULT_OPENING_BYTES,
            )?;
            let op = ObjectOpening::from_bytes(&raw)
                .map_err(|e| format!("decode pending next_opening_hex: {e:?}"))?;
            check_subscription_opening(&op)?;
        }
        Ok(())
    }
}

/// Cryptographically verify a contract file (`EscrowState` or `SubscriptionState`) being funded
/// by a vault `pay` call: validates the full 699-byte L1 opening, confirms `root_address == expected_to`,
/// confirms `payer_address == expected_recovery_key` (cold recovery custody), and returns the
/// verified counterparty (`payee_address` / `provider_address`) for `HostPolicy.recipient_allowlist`.
pub fn verify_contract_funding_target(
    contract_path: &Path,
    expected_to: &str,
    expected_recovery_key: &str,
) -> Result<String, String> {
    let bytes = read_regular_file_bounded(contract_path, MAX_VAULT_STATE_FILE_BYTES, true)?;
    let probe: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse contract file {}: {e}", contract_path.display()))?;
    let schema = probe
        .get("schema")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "contract file missing schema".to_string())?;
    match schema {
        ESCROW_STATE_SCHEMA => {
            let st: EscrowState = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse escrow contract: {e}"))?;
            st.validate()?;
            if st.root_address != expected_to {
                return Err("funding destination does not match verified escrow root_address".to_string());
            }
            if st.payer_address != expected_recovery_key {
                return Err(
                    "escrow payer_address must match vault cold recovery_key (refusing unguarded hot refund)"
                        .to_string(),
                );
            }
            Ok(st.payee_address)
        }
        SUB_STATE_SCHEMA => {
            let st: SubscriptionState = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse subscription contract: {e}"))?;
            st.validate()?;
            if st.current_root_address != expected_to {
                return Err(
                    "funding destination does not match verified subscription root_address"
                        .to_string(),
                );
            }
            if st.payer_address != expected_recovery_key {
                return Err(
                    "subscription payer_address must match vault cold recovery_key (refusing unguarded hot cancel)"
                        .to_string(),
                );
            }
            Ok(st.provider_address)
        }
        other => Err(format!("unsupported contract schema '{other}' for --contract-file")),
    }
}

// =========================================================================================
// 1. AI AGENT ESCROW (`refundable_payment`)
// =========================================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingContractTx {
    pub action: String,
    pub txid: String,
    pub intent_hex: String,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub created_height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_opening_hex: Option<String>,
    pub created_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowState {
    pub schema: String,
    pub escrow_id: String,
    pub memo: String,
    pub payer_address: String,
    pub payee_address: String,
    pub expiry_height: u64,
    pub max_fee_micronoid: u64,
    pub root_address: String,
    pub opening_hex: String,
    pub opening_sha256: String,
    pub tracked_balance_micronoid: u64,
    pub last_noid_tip: u64,
    pub closed: bool,
    pub status_label: String,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_empty_tip: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_tx: Option<PendingContractTx>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_uncertain: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_attempted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_reconciled_at: Option<String>,
}

impl EscrowState {
    pub fn decode_opening(&self) -> Result<ObjectOpening, String> {
        let raw = validate_canonical_lower_hex(
            "escrow.opening_hex",
            &self.opening_hex,
            MM_VAULT_OPENING_BYTES,
        )?;
        let op = ObjectOpening::from_bytes(&raw)
            .map_err(|e| format!("decode escrow opening: {e:?}"))?;
        check_escrow_opening(&op)?;
        Ok(op)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != ESCROW_STATE_SCHEMA {
            return Err(format!("unsupported escrow schema {}", self.schema));
        }
        validate_vault_id(&self.escrow_id)?;
        let payer = parse_noid_address(&self.payer_address)?;
        let payee = parse_noid_address(&self.payee_address)?;
        let op = self.decode_opening()?;
        let (expected, _) = build_escrow(
            &EscrowParams {
                payer,
                payee,
                expiry_height: self.expiry_height,
                max_fee_micronoid: self.max_fee_micronoid,
            },
            true,
        )?;
        let raw = op.to_bytes().map_err(|e| format!("encode escrow: {e:?}"))?;
        if raw != *expected.opening_bytes() {
            return Err("escrow opening does not match recorded parameters".to_string());
        }
        if op.root().to_bech32() != self.root_address {
            return Err("escrow root_address mismatch".to_string());
        }
        if sha256_hex(&raw) != self.opening_sha256 {
            return Err("escrow opening_sha256 mismatch".to_string());
        }
        if let Some(ref pend) = self.pending_tx {
            pend.validate(&["claim", "refund"], None)?;
        }
        Ok(())
    }

    pub fn save(&self, path: &Path, no_overwrite: bool) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self).map_err(|e| format!("serialize escrow: {e}"))?;
        write_atomic_0600(path, &data, no_overwrite)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_VAULT_STATE_FILE_BYTES, true)?;
        let st: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse escrow {}: {e}", path.display()))?;
        st.validate()?;
        Ok(st)
    }
}

#[derive(Clone, Debug)]
pub struct CreateEscrowRequest {
    pub escrow_path: PathBuf,
    pub escrow_id: String,
    pub memo: String,
    pub payer_address: String,
    pub payee_address: String,
    pub expiry_height: u64,
    pub max_fee_micronoid: u64,
    pub allow_low_occupancy_fee: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateEscrowReport {
    pub ok: bool,
    pub escrow_id: String,
    pub memo: String,
    pub payer_address: String,
    pub payee_address: String,
    pub root_address: String,
    pub expiry_height: u64,
    pub opening_sha256: String,
    pub sanity: EscrowSanityReport,
    #[serde(default)]
    pub backup_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<u64>,
}

pub fn create_escrow(req: &CreateEscrowRequest) -> Result<CreateEscrowReport, String> {
    create_escrow_with_backup(req, None)
}

pub fn create_escrow_with_backup(
    req: &CreateEscrowRequest,
    auto_backup: Option<ContractBackupConfig<'_>>,
) -> Result<CreateEscrowReport, String> {
    validate_vault_id(&req.escrow_id)?;
    let payer = parse_noid_address(&req.payer_address)?;
    let payee = parse_noid_address(&req.payee_address)?;
    let max_fee = if req.max_fee_micronoid == 0 {
        MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
    } else {
        req.max_fee_micronoid
    };
    let (compiled, sanity) = build_escrow(
        &EscrowParams {
            payer,
            payee,
            expiry_height: req.expiry_height,
            max_fee_micronoid: max_fee,
        },
        req.allow_low_occupancy_fee,
    )?;
    let opening_hex = hex::encode(compiled.opening_bytes());
    let opening_sha256 = sha256_hex(compiled.opening_bytes());
    let root = compiled.root_address().to_bech32();
    let st = EscrowState {
        schema: ESCROW_STATE_SCHEMA.to_string(),
        escrow_id: req.escrow_id.clone(),
        memo: req.memo.chars().filter(|c| !c.is_control()).take(128).collect(),
        payer_address: payer.to_bech32(),
        payee_address: payee.to_bech32(),
        expiry_height: req.expiry_height,
        max_fee_micronoid: max_fee,
        root_address: root.clone(),
        opening_hex,
        opening_sha256: opening_sha256.clone(),
        tracked_balance_micronoid: 0,
        last_noid_tip: 0,
        closed: false,
        status_label: "awaiting_funding".to_string(),
        created_at_unix: system_now_unix(),
        first_empty_tip: None,
        pending_tx: None,
        funding_uncertain: None,
        funding_error: None,
        funding_attempted_at: None,
        funding_reconciled_at: None,
    };
    st.save(&req.escrow_path, true)?;

    let (backup_refreshed, last_backup_at) = if let Some(cfg) = auto_backup {
        match refresh_vault_backup_for_contract(cfg) {
            Ok(ts) => (true, Some(ts)),
            Err(e) => {
                let _ = std::fs::remove_file(&req.escrow_path);
                return Err(format!("mandatory escrow .no1dbackup refresh failed: {e}"));
            }
        }
    } else {
        (false, None)
    };

    Ok(CreateEscrowReport {
        ok: true,
        escrow_id: st.escrow_id,
        memo: st.memo,
        payer_address: st.payer_address,
        payee_address: st.payee_address,
        root_address: root,
        expiry_height: st.expiry_height,
        opening_sha256,
        sanity,
        backup_refreshed,
        last_backup_at,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscrowStatusReport {
    pub ok: bool,
    pub escrow_id: String,
    pub memo: String,
    pub payer_address: String,
    pub payee_address: String,
    pub root_address: String,
    pub expiry_height: u64,
    pub current_tip: u64,
    pub blocks_until_refund: u64,
    pub can_refund_now: bool,
    pub balance_micronoid: u64,
    pub closed: bool,
    pub status_label: String,
    pub pending_txid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_confirmations: Option<u64>,
    pub finality_target: u64,
}

pub fn status_escrow(
    escrow_path: &Path,
    rpc: Option<&dyn NoidRpc>,
) -> Result<EscrowStatusReport, String> {
    let _lock = lock_vault_file(escrow_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = EscrowState::load(escrow_path)?;
    let mut pending_confirmations: Option<u64> = None;
    if let Some(r) = rpc {
        let tip = rpc_block_count(r).map_err(|e| format!("escrow blockCount: {e}"))?;
        if tip < st.last_noid_tip {
            return Err(format!(
                "RPC tip regressed from {} to {tip}; refusing to update escrow state",
                st.last_noid_tip
            ));
        }
        st.last_noid_tip = tip;

        if let Some(mut pend) = st.pending_tx.clone() {
            if let Some(info) = rpc_get_tx(r, &pend.txid).map_err(|e| format!("getTx: {e}"))? {
                let canonical = is_tx_canonical(r, &info)
                    .map_err(|e| format!("escrow blockHash check: {e}"))?;
                if info.confirmed && canonical {
                    pend.inclusion_height = info.inclusion_height;
                    pending_confirmations = Some(tx_confirmations(&info, tip));
                    if is_tx_final(&info, tip) {
                        let rem = rpc_object_instances(r, &st.opening_hex)
                            .map_err(|e| format!("getObjectInstances: {e}"))?;
                        st.pending_tx = None;
                        pending_confirmations = None;
                        if rem.is_empty() {
                            st.closed = true;
                            st.first_empty_tip = None;
                            st.tracked_balance_micronoid = 0;
                            st.status_label = if pend.action == "refund" {
                                "refunded".to_string()
                            } else {
                                "claimed".to_string()
                            };
                        } else {
                            st.first_empty_tip = None;
                            st.tracked_balance_micronoid = checked_slot_sum(&rem)?;
                        }
                    } else {
                        st.pending_tx = Some(pend);
                    }
                } else {
                    if info.confirmed && !canonical {
                        pend.inclusion_height = None;
                        st.pending_tx = Some(pend);
                    }
                    pending_confirmations = Some(0);
                }
            } else if tip >= pend.created_height.saturating_add(NOID_FINALITY_DEPTH)
                && pend
                    .inclusion_height
                    .is_none_or(|inc| tip >= inc.saturating_add(NOID_FINALITY_DEPTH - 1))
            {
                // H-2: Never clear pending settlement while still live in mempool.
                let in_mempool = rpc_tx_in_mempool(r, &pend.txid)
                    .map_err(|e| format!("escrow getMempoolEntry: {e}"))?;
                if in_mempool != Some(true) {
                    let rem = rpc_object_instances(r, &st.opening_hex)
                        .map_err(|e| format!("reconcile escrow: {e}"))?;
                    st.pending_tx = None;
                    if rem.is_empty() {
                        st.closed = true;
                        st.first_empty_tip = None;
                        st.tracked_balance_micronoid = 0;
                        st.status_label = if pend.action == "refund" {
                            "refunded".to_string()
                        } else if pend.action == "claim" {
                            "claimed".to_string()
                        } else {
                            "settled_or_claimed".to_string()
                        };
                    } else {
                        st.first_empty_tip = None;
                        st.tracked_balance_micronoid = checked_slot_sum(&rem)?;
                    }
                } else {
                    pending_confirmations = Some(0);
                }
            } else {
                pending_confirmations = Some(0);
            }
        }

        // M-8: Always verify live on-chain slots when no pending tx is in flight:
        // - If a coin IS live on-chain, reopen even if previously marked closed!
        // - If previously funded and now reading empty, require 18 blocks of emptiness
        //   (`tip >= first_empty_tip + NOID_FINALITY_DEPTH`) before marking closed!
        if st.pending_tx.is_none() {
            let slots = rpc_object_instances(r, &st.opening_hex)
                .map_err(|e| format!("getObjectInstances: {e}"))?;
            let sum = checked_slot_sum(&slots)?;
            let prev_balance = st.tracked_balance_micronoid;
            if sum > 0 {
                st.closed = false;
                st.first_empty_tip = None;
                st.tracked_balance_micronoid = sum;
                st.status_label = if tip >= st.expiry_height {
                    "expired_refundable".to_string()
                } else {
                    "active_escrow".to_string()
                };
            } else if !st.closed {
                if prev_balance > 0 || st.first_empty_tip.is_some() {
                    let first_empty = *st.first_empty_tip.get_or_insert(tip);
                    if tip >= first_empty.saturating_add(NOID_FINALITY_DEPTH) {
                        st.closed = true;
                        st.tracked_balance_micronoid = 0;
                        st.status_label = "settled_or_claimed".to_string();
                    } else {
                        st.status_label = "awaiting_empty_finality".to_string();
                    }
                } else {
                    st.tracked_balance_micronoid = 0;
                }
            }
        }
        st.save(escrow_path, false)?;
    }

    let tip = st.last_noid_tip;
    let blocks_until_refund = st.expiry_height.saturating_sub(tip);
    Ok(EscrowStatusReport {
        ok: true,
        escrow_id: st.escrow_id,
        memo: st.memo,
        payer_address: st.payer_address,
        payee_address: st.payee_address,
        root_address: st.root_address,
        expiry_height: st.expiry_height,
        current_tip: tip,
        blocks_until_refund,
        can_refund_now: !st.closed && tip >= st.expiry_height && st.tracked_balance_micronoid > 0,
        balance_micronoid: st.tracked_balance_micronoid,
        closed: st.closed,
        status_label: st.status_label,
        pending_txid: st.pending_tx.map(|p| p.txid),
        pending_confirmations,
        finality_target: NOID_FINALITY_DEPTH,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractActionReport {
    pub ok: bool,
    pub dry_run: bool,
    pub action: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub message: String,
    #[serde(default)]
    pub backup_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<u64>,
}

/// Execute either `refund` (payer at/after `expiry_height`) or `claim` (payee before `expiry_height`).
pub fn settle_escrow(
    escrow_path: &Path,
    rpc: &dyn NoidRpc,
    action: &str,
    wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
) -> Result<ContractActionReport, String> {
    settle_escrow_with_backup(escrow_path, rpc, action, wallet, dry_run, None)
}

pub fn settle_escrow_with_backup(
    escrow_path: &Path,
    rpc: &dyn NoidRpc,
    action: &str,
    wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
    auto_backup: Option<ContractBackupConfig<'_>>,
) -> Result<ContractActionReport, String> {
    if !matches!(action, "refund" | "claim") {
        return Err(format!("invalid escrow action {action:?}"));
    }
    let _lock = lock_vault_file(escrow_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = EscrowState::load(escrow_path)?;
    if st.pending_tx.is_some() {
        return Err("escrow settlement is already in flight; run escrow status to sync".to_string());
    }
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    let call_height = tip.saturating_add(1);
    let slots = rpc_object_instances(rpc, &st.opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    let slot_opt = slots.into_iter().max_by_key(|s| s.amount);
    // M-8: If a coin is actually live on-chain, reopen even if previously marked closed!
    if slot_opt.is_some() && st.closed {
        st.closed = false;
        st.first_empty_tip = None;
    }
    if st.closed {
        return Err("escrow is already settled and closed".to_string());
    }
    let balance = slot_opt
        .as_ref()
        .map(|s| s.amount)
        .unwrap_or(st.tracked_balance_micronoid);
    let est_fee = rpc_estimate_fee(rpc, 1, 1)
        .unwrap_or(MIN_CLOSE_FEE)
        .max(MIN_CLOSE_FEE);
    if est_fee > st.max_fee_micronoid {
        return Err(format!(
            "network close fee ({est_fee}) exceeds escrow max_fee ({})",
            st.max_fee_micronoid
        ));
    }

    if action == "refund" && call_height < st.expiry_height {
        let rem = st.expiry_height - call_height;
        let msg = format!(
            "Escrow refund unlocks at block {} ({rem} blocks remaining)",
            st.expiry_height
        );
        if dry_run {
            return Ok(ContractActionReport {
                ok: false,
                dry_run: true,
                action: action.to_string(),
                status: "locked_until_expiry".to_string(),
                txid: None,
                amount_micronoid: balance.saturating_sub(est_fee),
                fee_micronoid: est_fee,
                message: msg,
                backup_refreshed: false,
                last_backup_at: None,
            });
        }
        return Err(msg);
    }
    if action == "claim" && call_height >= st.expiry_height {
        return Err(format!(
            "Escrow expired at block {}; payee claim window closed",
            st.expiry_height
        ));
    }

    let net = balance.saturating_sub(est_fee);
    if dry_run {
        return Ok(ContractActionReport {
            ok: true,
            dry_run: true,
            action: action.to_string(),
            status: "ready".to_string(),
            txid: None,
            amount_micronoid: net,
            fee_micronoid: est_fee,
            message: format!("Ready to {action} {net} μNOID (fee {est_fee})"),
            backup_refreshed: false,
            last_backup_at: None,
        });
    }

    let slot = slot_opt.ok_or_else(|| "no funded escrow UTXO on chain".to_string())?;
    let opening = st.decode_opening()?;
    let anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;

    let (wf, pass) = wallet.ok_or_else(|| "wallet & passphrase required".to_string())?;
    let wkey = wf.unlock(pass)?;
    let expected_addr = if action == "refund" {
        &st.payer_address
    } else {
        &st.payee_address
    };
    if wkey.address().to_bech32() != *expected_addr {
        return Err(format!(
            "unlocked wallet address does not match escrow {action} authority"
        ));
    }

    // C-3: Non-adjacent empty slot allocation with up to 6 automatic retries on slot conflict.
    let mut exclude_slots: Vec<u32> = Vec::new();
    for attempt in 0..MAX_SLOT_CONFLICT_RETRIES {
        let picked = pick_output_slots(rpc, 1, slot.slot_index, &exclude_slots, attempt)?;
        let out_slot = picked[0];

        let mut secret: Zeroizing<[u8; 32]> = wkey.spend_secret();
        let input = TxInput {
            slot_index: slot.slot_index,
            creation_id: slot.creation_id,
            amount: slot.amount,
        };

        let proven = if action == "refund" {
            prove_escrow_refund(&opening, input, out_slot, est_fee, anchor, call_height, &mut *secret)?
        } else {
            prove_escrow_claim(&opening, input, out_slot, est_fee, anchor, call_height, &mut *secret)?
        };

        let (intent_bytes, local_txid) = encode_vault_intent(&opening, &proven.page, &proven.bundle)?;
        let intent_hex = hex::encode(&intent_bytes);
        st.last_noid_tip = tip;
        st.pending_tx = Some(PendingContractTx {
            action: action.to_string(),
            txid: local_txid.clone(),
            intent_hex: intent_hex.clone(),
            amount_micronoid: proven.swept_amount,
            fee_micronoid: est_fee,
            created_height: call_height,
            inclusion_height: None,
            next_opening_hex: None,
            created_at_unix: system_now_unix(),
        });
        st.save(escrow_path, false)?;

        let (backup_refreshed, last_backup_at) = if let Some(cfg) = auto_backup {
            match refresh_vault_backup_for_contract(cfg) {
                Ok(ts) => (true, Some(ts)),
                Err(e) => {
                    st.pending_tx = None;
                    let _ = st.save(escrow_path, false);
                    return Err(format!(
                        "pre-broadcast escrow .no1dbackup refresh failed (aborted): {e}"
                    ));
                }
            }
        } else {
            (false, None)
        };

        match rpc_submit_tx_intent(rpc, &intent_hex) {
            Ok(node_txid) => {
                if node_txid != local_txid {
                    return Err("RPC returned mismatched escrow txid".to_string());
                }
                return Ok(ContractActionReport {
                    ok: true,
                    dry_run: false,
                    action: action.to_string(),
                    status: "submitted".to_string(),
                    txid: Some(local_txid),
                    amount_micronoid: proven.swept_amount,
                    fee_micronoid: est_fee,
                    message: format!("Escrow {action} submitted; awaiting 18-block finality"),
                    backup_refreshed,
                    last_backup_at,
                });
            }
            Err(RpcError::NotSent(e)) => {
                st.pending_tx = None;
                let _ = st.save(escrow_path, false);
                return Err(format!("escrow {action} NOT sent: {e}"));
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
                        "escrow {action} broadcast uncertain (pending_tx preserved): rpc {code}: {message}"
                    ));
                }
                let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
                let still_unspent = rpc_object_instances(rpc, &st.opening_hex)
                    .map(|v| {
                        v.iter().any(|s| {
                            s.slot_index == slot.slot_index && s.creation_id == slot.creation_id
                        })
                    })
                    .unwrap_or(false);
                if not_in_chain && still_unspent {
                    st.pending_tx = None;
                    let _ = st.save(escrow_path, false);
                    if is_slot_conflict_error(&message) && attempt + 1 < MAX_SLOT_CONFLICT_RETRIES {
                        exclude_slots.push(out_slot);
                        continue;
                    }
                    return Err(format!(
                        "node rejected escrow {action} (rpc {code}: {message}); pending_tx cleared safely"
                    ));
                }
                return Err(format!(
                    "node returned rpc error ({code}: {message}); pending_tx preserved"
                ));
            }
            Err(e) => return Err(format!("escrow {action} broadcast uncertain: {e}")),
        }
    }
    Err(format!("escrow {action} failed after exhausting output slot retries"))
}

// =========================================================================================
// 2. CONSENSUS SUBSCRIPTIONS (`recurring_payment`)
// =========================================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionState {
    pub schema: String,
    pub sub_id: String,
    pub label: String,
    pub payer_address: String,
    pub provider_address: String,
    pub first_due_height: u64,
    pub period_blocks: u64,
    pub payment_micronoid: u64,
    pub recover_at: u64,
    pub max_fee_micronoid: u64,
    pub initial_root_address: String,
    pub current_root_address: String,
    pub initial_opening_hex: String,
    pub current_opening_hex: String,
    pub claims_paid: u64,
    pub next_due_height: u64,
    pub tracked_balance_micronoid: u64,
    pub last_noid_tip: u64,
    pub closed: bool,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scanned_height: Option<u64>,
    #[serde(default)]
    pub ever_funded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_tx: Option<PendingContractTx>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_uncertain: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_attempted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_reconciled_at: Option<String>,
}

impl SubscriptionState {
    pub fn decode_current_opening(&self) -> Result<ObjectOpening, String> {
        let raw = validate_canonical_lower_hex(
            "sub.current_opening_hex",
            &self.current_opening_hex,
            MM_VAULT_OPENING_BYTES,
        )?;
        let op = ObjectOpening::from_bytes(&raw)
            .map_err(|e| format!("decode subscription opening: {e:?}"))?;
        check_subscription_opening(&op)?;
        Ok(op)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != SUB_STATE_SCHEMA {
            return Err(format!("unsupported subscription schema {}", self.schema));
        }
        validate_vault_id(&self.sub_id)?;
        let payer = parse_noid_address(&self.payer_address)?;
        let payee = parse_noid_address(&self.provider_address)?;
        let (expected, _) = build_subscription(
            &SubscriptionParams {
                payer,
                payee,
                first_due_height: self.first_due_height,
                period_blocks: self.period_blocks,
                payment_micronoid: self.payment_micronoid,
                recover_at: self.recover_at,
                max_fee_micronoid: self.max_fee_micronoid,
            },
            true,
        )?;
        let init_raw = validate_canonical_lower_hex(
            "sub.initial_opening_hex",
            &self.initial_opening_hex,
            MM_VAULT_OPENING_BYTES,
        )?;
        if init_raw.as_slice() != expected.opening_bytes().as_slice() {
            return Err("subscription initial_opening_hex does not match parameters".to_string());
        }
        if expected.root_address().to_bech32() != self.initial_root_address {
            return Err("subscription initial_root_address mismatch".to_string());
        }
        let cur = self.decode_current_opening()?;
        verify_subscription_invariance(&cur, expected.opening())?;
        if cur.root().to_bech32() != self.current_root_address {
            return Err("subscription current_root_address mismatch".to_string());
        }
        let [claims, next_due] = subscription_counters(&cur);
        if claims != self.claims_paid || next_due != self.next_due_height {
            return Err("subscription counter state mismatch".to_string());
        }
        if let Some(ref pend) = self.pending_tx {
            pend.validate(&["pull", "cancel"], Some("pull"))?;
        }
        Ok(())
    }

    pub fn save(&self, path: &Path, no_overwrite: bool) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize subscription: {e}"))?;
        write_atomic_0600(path, &data, no_overwrite)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_VAULT_STATE_FILE_BYTES, true)?;
        let st: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse subscription {}: {e}", path.display()))?;
        st.validate()?;
        Ok(st)
    }
}

#[derive(Clone, Debug)]
pub struct CreateSubRequest {
    pub sub_path: PathBuf,
    pub sub_id: String,
    pub label: String,
    pub payer_address: String,
    pub provider_address: String,
    pub first_due_height: u64,
    pub period_blocks: u64,
    pub payment_micronoid: u64,
    pub recover_at: u64,
    pub max_fee_micronoid: u64,
    pub allow_low_occupancy_fee: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateSubReport {
    pub ok: bool,
    pub sub_id: String,
    pub label: String,
    pub payer_address: String,
    pub provider_address: String,
    pub root_address: String,
    pub payment_micronoid: u64,
    pub period_blocks: u64,
    pub first_due_height: u64,
    pub recover_at: u64,
    pub opening_sha256: String,
    pub sanity: SubscriptionSanityReport,
    #[serde(default)]
    pub backup_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<u64>,
}

pub fn create_subscription(req: &CreateSubRequest) -> Result<CreateSubReport, String> {
    create_subscription_with_backup(req, None)
}

pub fn create_subscription_with_backup(
    req: &CreateSubRequest,
    auto_backup: Option<ContractBackupConfig<'_>>,
) -> Result<CreateSubReport, String> {
    validate_vault_id(&req.sub_id)?;
    let payer = parse_noid_address(&req.payer_address)?;
    let payee = parse_noid_address(&req.provider_address)?;
    let max_fee = if req.max_fee_micronoid == 0 {
        MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
    } else {
        req.max_fee_micronoid
    };
    let (compiled, sanity) = build_subscription(
        &SubscriptionParams {
            payer,
            payee,
            first_due_height: req.first_due_height,
            period_blocks: req.period_blocks,
            payment_micronoid: req.payment_micronoid,
            recover_at: req.recover_at,
            max_fee_micronoid: max_fee,
        },
        req.allow_low_occupancy_fee,
    )?;
    let op_hex = hex::encode(compiled.opening_bytes());
    let op_sha = sha256_hex(compiled.opening_bytes());
    let root = compiled.root_address().to_bech32();
    let [claims, next_due] = subscription_counters(compiled.opening());

    let st = SubscriptionState {
        schema: SUB_STATE_SCHEMA.to_string(),
        sub_id: req.sub_id.clone(),
        label: if req.label.trim().is_empty() {
            "AI Subscription".to_string()
        } else {
            req.label.chars().filter(|c| !c.is_control()).take(64).collect()
        },
        payer_address: payer.to_bech32(),
        provider_address: payee.to_bech32(),
        first_due_height: req.first_due_height,
        period_blocks: req.period_blocks,
        payment_micronoid: req.payment_micronoid,
        recover_at: req.recover_at,
        max_fee_micronoid: max_fee,
        initial_root_address: root.clone(),
        current_root_address: root.clone(),
        initial_opening_hex: op_hex.clone(),
        current_opening_hex: op_hex,
        claims_paid: claims,
        next_due_height: next_due,
        tracked_balance_micronoid: 0,
        last_noid_tip: 0,
        closed: false,
        created_at_unix: system_now_unix(),
        last_scanned_height: None,
        ever_funded: false,
        pending_tx: None,
        funding_uncertain: None,
        funding_error: None,
        funding_attempted_at: None,
        funding_reconciled_at: None,
    };
    st.save(&req.sub_path, true)?;

    let (backup_refreshed, last_backup_at) = if let Some(cfg) = auto_backup {
        match refresh_vault_backup_for_contract(cfg) {
            Ok(ts) => (true, Some(ts)),
            Err(e) => {
                let _ = std::fs::remove_file(&req.sub_path);
                return Err(format!("mandatory subscription .no1dbackup refresh failed: {e}"));
            }
        }
    } else {
        (false, None)
    };

    Ok(CreateSubReport {
        ok: true,
        sub_id: st.sub_id,
        label: st.label,
        payer_address: st.payer_address,
        provider_address: st.provider_address,
        root_address: root,
        payment_micronoid: st.payment_micronoid,
        period_blocks: st.period_blocks,
        first_due_height: st.first_due_height,
        recover_at: st.recover_at,
        opening_sha256: op_sha,
        sanity,
        backup_refreshed,
        last_backup_at,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubStatusReport {
    pub ok: bool,
    pub sub_id: String,
    pub label: String,
    pub payer_address: String,
    pub provider_address: String,
    pub current_root_address: String,
    pub payment_micronoid: u64,
    pub period_blocks: u64,
    pub claims_paid: u64,
    pub next_due_height: u64,
    pub recover_at: u64,
    pub current_tip: u64,
    pub blocks_until_cancel: u64,
    pub can_cancel_now: bool,
    pub balance_micronoid: u64,
    pub closed: bool,
    pub pending_txid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_confirmations: Option<u64>,
    pub finality_target: u64,
}

/// Derive the canonical `ObjectOpening` after `extra_claims` pulls where the last pull occurred at
/// `final_pull_height`. Because `recurring_payment` state depends only on `(claims_paid, next_due_height)`,
/// intermediate pull heights collapse deterministically into `claims_paid + extra_claims` and
/// `final_pull_height + period_blocks`.
fn derive_subscription_at_step(
    cur: &ObjectOpening,
    extra_claims: u64,
    final_pull_height: u64,
    period_blocks: u64,
) -> Result<ObjectOpening, String> {
    if extra_claims == 0 {
        return Ok(cur.clone());
    }
    let [_, cur_next_due] = subscription_counters(cur);
    let mut op = cur.clone();
    for step in 0..(extra_claims - 1) {
        let h = cur_next_due
            .checked_add(step.saturating_mul(period_blocks))
            .ok_or_else(|| "subscription step height overflow".to_string())?;
        op = derive_subscription_successor(&op, h, period_blocks)?;
    }
    derive_subscription_successor(&op, final_pull_height, period_blocks)
}

/// H-5: Monotonically discover the live funded successor opening across arbitrary numbers of
/// provider pulls and late pulls (up to `min(tip, recover_at - 1)`), persisting forward scan
/// progress in `st.last_scanned_height` in bounded `MAX_SUB_SCAN_PROBES` chunks without ever
/// rewinding or looping. Saves completed-height progress to `sub_path` even on RPC error (e.g.
/// 429 rate-limit). Returns `Ok((found_funded, completed_full_scan))`.
fn scan_subscription_successor_chain(
    sub_path: &Path,
    st: &mut SubscriptionState,
    rpc: &dyn NoidRpc,
    tip: u64,
) -> Result<(bool, bool), String> {
    let max_h = tip.min(st.recover_at.saturating_sub(1));
    if st.next_due_height > max_h || st.period_blocks == 0 {
        return Ok((false, true));
    }
    let start_h = st
        .last_scanned_height
        .map(|lh| lh.saturating_add(1).max(st.next_due_height))
        .unwrap_or(st.next_due_height);
    if start_h > max_h {
        return Ok((false, true));
    }

    let cur = st.decode_current_opening()?;
    let mut probes: usize = 0;
    let mut last_completed_h: Option<u64> = None;

    for h in start_h..=max_h {
        let max_k = ((h - st.next_due_height) / st.period_blocks)
            .saturating_add(1)
            .min(MAX_SUB_SCAN_K);
        let needed = max_k as usize;
        if probes > 0 && probes.saturating_add(needed) > MAX_SUB_SCAN_PROBES {
            st.last_scanned_height = Some(h.saturating_sub(1));
            return Ok((false, false));
        }
        for k in 1..=max_k {
            if let Ok(succ) = derive_subscription_at_step(&cur, k, h, st.period_blocks) {
                if let Ok(raw) = succ.to_bytes() {
                    let succ_hex = hex::encode(raw);
                    let succ_slots = match rpc_object_instances(rpc, &succ_hex) {
                        Ok(slots) => slots,
                        Err(e) => {
                            if let Some(done_h) = last_completed_h {
                                st.last_scanned_height = Some(done_h);
                                let _ = st.save(sub_path, false);
                            }
                            return Err(format!("scan sub successor (k={k}, h={h}): {e}"));
                        }
                    };
                    probes += 1;
                    if !succ_slots.is_empty() {
                        verify_subscription_invariance(&succ, &cur)?;
                        let [claims, next_due] = subscription_counters(&succ);
                        st.current_opening_hex = succ_hex;
                        st.current_root_address = succ.root().to_bech32();
                        st.claims_paid = claims;
                        st.next_due_height = next_due;
                        st.tracked_balance_micronoid = checked_slot_sum(&succ_slots)?;
                        st.ever_funded = true;
                        st.last_scanned_height = None;
                        return Ok((true, false));
                    }
                }
            }
        }
        last_completed_h = Some(h);
        if probes >= MAX_SUB_SCAN_PROBES && h < max_h {
            st.last_scanned_height = Some(h);
            return Ok((false, false));
        }
    }
    st.last_scanned_height = Some(max_h);
    Ok((false, true))
}

pub fn status_subscription(
    sub_path: &Path,
    rpc: Option<&dyn NoidRpc>,
) -> Result<SubStatusReport, String> {
    let _lock = lock_vault_file(sub_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = SubscriptionState::load(sub_path)?;
    let mut pending_confirmations: Option<u64> = None;
    if let Some(r) = rpc {
        let tip = rpc_block_count(r).map_err(|e| format!("sub blockCount: {e}"))?;
        if tip < st.last_noid_tip {
            return Err(format!(
                "RPC tip regressed from {} to {tip}; refusing to update subscription state",
                st.last_noid_tip
            ));
        }
        st.last_noid_tip = tip;

        if let Some(mut pend) = st.pending_tx.clone() {
            if let Some(info) = rpc_get_tx(r, &pend.txid).map_err(|e| format!("getTx: {e}"))? {
                let canonical = is_tx_canonical(r, &info)
                    .map_err(|e| format!("sub blockHash check: {e}"))?;
                if info.confirmed && canonical {
                    pend.inclusion_height = info.inclusion_height;
                    pending_confirmations = Some(tx_confirmations(&info, tip));
                    if is_tx_final(&info, tip) {
                        if pend.action == "pull" {
                            let nh = pend.next_opening_hex.ok_or_else(|| {
                                "corrupt pending pull missing next_opening_hex".to_string()
                            })?;
                            let raw = validate_canonical_lower_hex(
                                "sub.next_opening",
                                &nh,
                                MM_VAULT_OPENING_BYTES,
                            )?;
                            let nop = ObjectOpening::from_bytes(&raw)
                                .map_err(|e| format!("decode sub successor: {e:?}"))?;
                            check_subscription_opening(&nop)?;
                            let cur = st.decode_current_opening()?;
                            verify_subscription_invariance(&nop, &cur)?;
                            let slots = rpc_object_instances(r, &nh)
                                .map_err(|e| format!("verify sub successor: {e}"))?;
                            if slots.is_empty() {
                                return Err(
                                    "RPC confirmed pull tx but successor UTXO not found on-chain; refusing blind state advance"
                                        .to_string(),
                                );
                            }
                            let [claims, next_due] = subscription_counters(&nop);
                            st.current_opening_hex = nh;
                            st.current_root_address = nop.root().to_bech32();
                            st.claims_paid = claims;
                            st.next_due_height = next_due;
                            st.tracked_balance_micronoid = checked_slot_sum(&slots)?;
                            st.ever_funded = true;
                            st.last_scanned_height = None;
                            st.pending_tx = None;
                            pending_confirmations = None;
                        } else {
                            let rem = rpc_object_instances(r, &st.current_opening_hex)
                                .map_err(|e| format!("verify sub close: {e}"))?;
                            st.pending_tx = None;
                            pending_confirmations = None;
                            if rem.is_empty() {
                                st.closed = true;
                                st.tracked_balance_micronoid = 0;
                            } else {
                                st.tracked_balance_micronoid = checked_slot_sum(&rem)?;
                                st.ever_funded = true;
                            }
                        }
                    } else {
                        st.pending_tx = Some(pend);
                    }
                } else {
                    if info.confirmed && !canonical {
                        pend.inclusion_height = None;
                        st.pending_tx = Some(pend);
                    }
                    pending_confirmations = Some(0);
                }
            } else if tip >= pend.created_height.saturating_add(NOID_FINALITY_DEPTH)
                && pend
                    .inclusion_height
                    .is_none_or(|inc| tip >= inc.saturating_add(NOID_FINALITY_DEPTH - 1))
            {
                // H-2: Never clear pending tx while still live in mempool.
                let in_mempool = rpc_tx_in_mempool(r, &pend.txid)
                    .map_err(|e| format!("sub getMempoolEntry: {e}"))?;
                if in_mempool != Some(true) {
                    let cur_slots = rpc_object_instances(r, &st.current_opening_hex)
                        .map_err(|e| format!("reconcile sub current: {e}"))?;
                    if pend.action == "pull" {
                        let nh = pend.next_opening_hex.clone().ok_or_else(|| {
                            "corrupt pending pull missing next_opening_hex".to_string()
                        })?;
                        let succ_slots = rpc_object_instances(r, &nh)
                            .map_err(|e| format!("reconcile sub successor: {e}"))?;
                        if !succ_slots.is_empty() && cur_slots.is_empty() {
                            // H-1: Pruned pull finalized on chain -> advance to successor!
                            let raw = validate_canonical_lower_hex(
                                "sub.next_opening",
                                &nh,
                                MM_VAULT_OPENING_BYTES,
                            )?;
                            let nop = ObjectOpening::from_bytes(&raw)
                                .map_err(|e| format!("decode sub successor: {e:?}"))?;
                            check_subscription_opening(&nop)?;
                            let cur = st.decode_current_opening()?;
                            verify_subscription_invariance(&nop, &cur)?;
                            let [claims, next_due] = subscription_counters(&nop);
                            st.current_opening_hex = nh;
                            st.current_root_address = nop.root().to_bech32();
                            st.claims_paid = claims;
                            st.next_due_height = next_due;
                            st.tracked_balance_micronoid = checked_slot_sum(&succ_slots)?;
                            st.ever_funded = true;
                            st.last_scanned_height = None;
                            st.pending_tx = None;
                        } else if succ_slots.is_empty() && !cur_slots.is_empty() {
                            st.pending_tx = None;
                            st.tracked_balance_micronoid = checked_slot_sum(&cur_slots)?;
                        }
                    } else if cur_slots.is_empty() {
                        // H-1: Pruned cancel finalized on chain -> close!
                        st.closed = true;
                        st.tracked_balance_micronoid = 0;
                        st.pending_tx = None;
                    } else {
                        st.pending_tx = None;
                        st.tracked_balance_micronoid = checked_slot_sum(&cur_slots)?;
                    }
                } else {
                    pending_confirmations = Some(0);
                }
            } else {
                pending_confirmations = Some(0);
            }
        }

        if !st.closed && st.pending_tx.is_none() {
            let slots = rpc_object_instances(r, &st.current_opening_hex)
                .map_err(|e| format!("getObjectInstances: {e}"))?;
            let sum = checked_slot_sum(&slots)?;
            if sum > 0 {
                st.tracked_balance_micronoid = sum;
                st.ever_funded = true;
                st.last_scanned_height = None;
            } else if (st.tracked_balance_micronoid > 0 || st.ever_funded || st.claims_paid > 0)
                && tip >= st.next_due_height
            {
                let (found, completed) =
                    scan_subscription_successor_chain(sub_path, &mut st, r, tip)?;
                if !found && completed && tip >= st.recover_at {
                    // Exhaustive scan up to recover_at found no live successor anywhere in chain.
                    st.tracked_balance_micronoid = 0;
                }
            } else if !st.ever_funded && st.claims_paid == 0 {
                st.tracked_balance_micronoid = 0;
            }
        }
        st.save(sub_path, false)?;
    }

    let tip = st.last_noid_tip;
    let blocks_until_cancel = st.recover_at.saturating_sub(tip);
    Ok(SubStatusReport {
        ok: true,
        sub_id: st.sub_id,
        label: st.label,
        payer_address: st.payer_address,
        provider_address: st.provider_address,
        current_root_address: st.current_root_address,
        payment_micronoid: st.payment_micronoid,
        period_blocks: st.period_blocks,
        claims_paid: st.claims_paid,
        next_due_height: st.next_due_height,
        recover_at: st.recover_at,
        current_tip: tip,
        blocks_until_cancel,
        can_cancel_now: !st.closed && tip >= st.recover_at && st.tracked_balance_micronoid > 0,
        balance_micronoid: st.tracked_balance_micronoid,
        closed: st.closed,
        pending_txid: st.pending_tx.map(|p| p.txid),
        pending_confirmations,
        finality_target: NOID_FINALITY_DEPTH,
    })
}

/// Payer sweeps remaining unused subscription funds at/after `recover_at`.
pub fn cancel_subscription(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    payer_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
) -> Result<ContractActionReport, String> {
    cancel_subscription_with_backup(sub_path, rpc, payer_wallet, dry_run, None)
}

pub fn cancel_subscription_with_backup(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    payer_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
    auto_backup: Option<ContractBackupConfig<'_>>,
) -> Result<ContractActionReport, String> {
    let _lock = lock_vault_file(sub_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = SubscriptionState::load(sub_path)?;
    if st.closed {
        return Err("subscription is already closed".to_string());
    }
    if st.pending_tx.is_some() {
        return Err("subscription transaction already in flight".to_string());
    }
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    let call_height = tip.saturating_add(1);
    let mut slots = rpc_object_instances(rpc, &st.current_opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    // H-5: If current opening is empty (provider pulled independently), scan successor chain before cancelling!
    let mut scan_in_progress = false;
    if slots.is_empty() && tip >= st.next_due_height {
        st.last_noid_tip = st.last_noid_tip.max(tip);
        let prev_scanned = st.last_scanned_height;
        let (found, completed) = scan_subscription_successor_chain(sub_path, &mut st, rpc, tip)?;
        if found {
            st.save(sub_path, false)?;
            slots = rpc_object_instances(rpc, &st.current_opening_hex)
                .map_err(|e| format!("getObjectInstances: {e}"))?;
        } else {
            if !completed {
                scan_in_progress = true;
            }
            if st.last_scanned_height != prev_scanned {
                st.save(sub_path, false)?;
            }
        }
    }
    let slot_opt = slots.into_iter().max_by_key(|s| s.amount);
    let balance = slot_opt
        .as_ref()
        .map(|s| s.amount)
        .unwrap_or(st.tracked_balance_micronoid);
    let est_fee = rpc_estimate_fee(rpc, 1, 1)
        .unwrap_or(MIN_CLOSE_FEE)
        .max(MIN_CLOSE_FEE);
    if est_fee > st.max_fee_micronoid {
        return Err("network close fee exceeds subscription max_fee".to_string());
    }
    if call_height < st.recover_at {
        let rem = st.recover_at - call_height;
        let msg = format!(
            "Subscription sweep unlocks at block {} ({rem} blocks remaining)",
            st.recover_at
        );
        if dry_run {
            return Ok(ContractActionReport {
                ok: false,
                dry_run: true,
                action: "cancel".to_string(),
                status: "locked_until_recover_at".to_string(),
                txid: None,
                amount_micronoid: balance.saturating_sub(est_fee),
                fee_micronoid: est_fee,
                message: msg,
                backup_refreshed: false,
                last_backup_at: None,
            });
        }
        return Err(msg);
    }
    if dry_run {
        if slot_opt.is_none() && scan_in_progress {
            let scanned = st.last_scanned_height.unwrap_or(st.next_due_height);
            return Ok(ContractActionReport {
                ok: false,
                dry_run: true,
                action: "cancel".to_string(),
                status: "scan_in_progress".to_string(),
                txid: None,
                amount_micronoid: 0,
                fee_micronoid: est_fee,
                message: format!(
                    "subscription successor scan still in progress (scanned up to height {scanned} of tip {tip}); run sync or cancel again to continue"
                ),
                backup_refreshed: false,
                last_backup_at: None,
            });
        }
        return Ok(ContractActionReport {
            ok: true,
            dry_run: true,
            action: "cancel".to_string(),
            status: "ready".to_string(),
            txid: None,
            amount_micronoid: balance.saturating_sub(est_fee),
            fee_micronoid: est_fee,
            message: format!(
                "Ready to close subscription and sweep {} μNOID",
                balance.saturating_sub(est_fee)
            ),
            backup_refreshed: false,
            last_backup_at: None,
        });
    }

    let slot = slot_opt.ok_or_else(|| {
        if scan_in_progress {
            let scanned = st.last_scanned_height.unwrap_or(st.next_due_height);
            format!(
                "subscription successor scan still in progress (scanned up to height {scanned} of tip {tip}); run sync or cancel again to continue"
            )
        } else {
            "no funded subscription UTXO on chain".to_string()
        }
    })?;
    let opening = st.decode_current_opening()?;
    let anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let (wf, pass) = payer_wallet.ok_or_else(|| "payer wallet & passphrase required".to_string())?;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != st.payer_address {
        return Err("unlocked wallet does not match subscription payer_address".to_string());
    }

    // C-3: Non-adjacent empty slot allocation with up to 6 automatic retries on slot conflict.
    let mut exclude_slots: Vec<u32> = Vec::new();
    for attempt in 0..MAX_SLOT_CONFLICT_RETRIES {
        let picked = pick_output_slots(rpc, 1, slot.slot_index, &exclude_slots, attempt)?;
        let out_slot = picked[0];

        let mut secret: Zeroizing<[u8; 32]> = wkey.spend_secret();
        let proven = prove_subscription_cancel(
            &opening,
            TxInput {
                slot_index: slot.slot_index,
                creation_id: slot.creation_id,
                amount: slot.amount,
            },
            out_slot,
            est_fee,
            anchor,
            call_height,
            &mut *secret,
        )?;

        let (intent_bytes, local_txid) = encode_vault_intent(&opening, &proven.page, &proven.bundle)?;
        let intent_hex = hex::encode(&intent_bytes);
        st.last_noid_tip = tip;
        st.pending_tx = Some(PendingContractTx {
            action: "cancel".to_string(),
            txid: local_txid.clone(),
            intent_hex: intent_hex.clone(),
            amount_micronoid: proven.swept_amount,
            fee_micronoid: est_fee,
            created_height: call_height,
            inclusion_height: None,
            next_opening_hex: None,
            created_at_unix: system_now_unix(),
        });
        st.save(sub_path, false)?;

        let (backup_refreshed, last_backup_at) = if let Some(cfg) = auto_backup {
            match refresh_vault_backup_for_contract(cfg) {
                Ok(ts) => (true, Some(ts)),
                Err(e) => {
                    st.pending_tx = None;
                    let _ = st.save(sub_path, false);
                    return Err(format!(
                        "pre-broadcast subscription cancel .no1dbackup refresh failed (aborted): {e}"
                    ));
                }
            }
        } else {
            (false, None)
        };

        match rpc_submit_tx_intent(rpc, &intent_hex) {
            Ok(node_txid) => {
                if node_txid != local_txid {
                    return Err("RPC returned mismatched subscription cancel txid".to_string());
                }
                return Ok(ContractActionReport {
                    ok: true,
                    dry_run: false,
                    action: "cancel".to_string(),
                    status: "submitted".to_string(),
                    txid: Some(local_txid),
                    amount_micronoid: proven.swept_amount,
                    fee_micronoid: est_fee,
                    message: "Subscription sweep submitted; awaiting 18-block finality".to_string(),
                    backup_refreshed,
                    last_backup_at,
                });
            }
            Err(RpcError::NotSent(e)) => {
                st.pending_tx = None;
                let _ = st.save(sub_path, false);
                return Err(format!("subscription cancel NOT sent: {e}"));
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
                        "subscription cancel broadcast uncertain (pending_tx preserved): rpc {code}: {message}"
                    ));
                }
                let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
                let still_unspent = rpc_object_instances(rpc, &st.current_opening_hex)
                    .map(|v| {
                        v.iter().any(|s| {
                            s.slot_index == slot.slot_index && s.creation_id == slot.creation_id
                        })
                    })
                    .unwrap_or(false);
                if not_in_chain && still_unspent {
                    st.pending_tx = None;
                    let _ = st.save(sub_path, false);
                    if is_slot_conflict_error(&message) && attempt + 1 < MAX_SLOT_CONFLICT_RETRIES {
                        exclude_slots.push(out_slot);
                        continue;
                    }
                    return Err(format!(
                        "node rejected subscription cancel (rpc {code}: {message}); pending_tx cleared safely"
                    ));
                }
                return Err(format!(
                    "node returned rpc error ({code}: {message}); pending_tx preserved"
                ));
            }
            Err(e) => return Err(format!("subscription cancel broadcast uncertain: {e}")),
        }
    }
    Err("subscription cancel failed after exhausting output slot retries".to_string())
}

/// Provider pulls ONE exact scheduled payment when `height >= next_due_height`.
pub fn pull_subscription(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    provider_wallet: (&WalletFile, &Passphrase),
) -> Result<ContractActionReport, String> {
    pull_subscription_with_backup(sub_path, rpc, provider_wallet, None)
}

pub fn pull_subscription_with_backup(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    provider_wallet: (&WalletFile, &Passphrase),
    auto_backup: Option<ContractBackupConfig<'_>>,
) -> Result<ContractActionReport, String> {
    let _lock = lock_vault_file(sub_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = SubscriptionState::load(sub_path)?;
    if st.closed || st.pending_tx.is_some() {
        return Err("subscription is closed or busy".to_string());
    }
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    let call_height = tip.saturating_add(1);
    let slots = rpc_object_instances(rpc, &st.current_opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    let slot = slots
        .into_iter()
        .max_by_key(|s| s.amount)
        .ok_or_else(|| "no funded subscription UTXO on chain".to_string())?;
    let est_fee = rpc_estimate_fee(rpc, 1, 2)
        .unwrap_or(MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY)
        .max(MIN_CONTINUING_PAYMENT_FEE_BASE);
    if est_fee > st.max_fee_micronoid {
        return Err("network fee exceeds subscription max_fee".to_string());
    }
    let opening = st.decode_current_opening()?;
    let anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let next_cid = slot
        .creation_id
        .checked_add(1)
        .ok_or_else(|| "creation_id overflow".to_string())?;

    let (wf, pass) = provider_wallet;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != st.provider_address {
        return Err("unlocked wallet does not match subscription provider_address".to_string());
    }

    // C-3: Non-adjacent empty slot allocation with up to 6 automatic retries on slot conflict.
    let mut exclude_slots: Vec<u32> = Vec::new();
    for attempt in 0..MAX_SLOT_CONFLICT_RETRIES {
        let picked = pick_output_slots(rpc, 2, slot.slot_index, &exclude_slots, attempt)?;
        let succ_slot = picked[0];
        let pay_slot = picked[1];

        let mut secret: Zeroizing<[u8; 32]> = wkey.spend_secret();
        let proven = prove_subscription_pull(
            &opening,
            TxInput {
                slot_index: slot.slot_index,
                creation_id: slot.creation_id,
                amount: slot.amount,
            },
            succ_slot,
            pay_slot,
            st.payment_micronoid,
            est_fee,
            anchor,
            call_height,
            &mut *secret,
            next_cid,
        )?;

        let (intent_bytes, local_txid) = encode_vault_intent(&opening, &proven.page, &proven.bundle)?;
        let intent_hex = hex::encode(&intent_bytes);
        let next_op_hex = hex::encode(
            proven
                .successor
                .to_bytes()
                .map_err(|e| format!("encode sub successor: {e:?}"))?,
        );

        st.last_noid_tip = tip;
        st.ever_funded = true;
        st.pending_tx = Some(PendingContractTx {
            action: "pull".to_string(),
            txid: local_txid.clone(),
            intent_hex: intent_hex.clone(),
            amount_micronoid: st.payment_micronoid,
            fee_micronoid: est_fee,
            created_height: call_height,
            inclusion_height: None,
            next_opening_hex: Some(next_op_hex),
            created_at_unix: system_now_unix(),
        });
        st.save(sub_path, false)?;

        let (backup_refreshed, last_backup_at) = if let Some(cfg) = auto_backup {
            match refresh_vault_backup_for_contract(cfg) {
                Ok(ts) => (true, Some(ts)),
                Err(e) => {
                    st.pending_tx = None;
                    let _ = st.save(sub_path, false);
                    return Err(format!(
                        "pre-broadcast subscription pull .no1dbackup refresh failed (aborted): {e}"
                    ));
                }
            }
        } else {
            (false, None)
        };

        match rpc_submit_tx_intent(rpc, &intent_hex) {
            Ok(node_txid) => {
                if node_txid != local_txid {
                    return Err("RPC returned mismatched subscription pull txid".to_string());
                }
                return Ok(ContractActionReport {
                    ok: true,
                    dry_run: false,
                    action: "pull".to_string(),
                    status: "submitted".to_string(),
                    txid: Some(local_txid),
                    amount_micronoid: st.payment_micronoid,
                    fee_micronoid: est_fee,
                    message: "Subscription payment pull submitted; awaiting 18-block finality"
                        .to_string(),
                    backup_refreshed,
                    last_backup_at,
                });
            }
            Err(RpcError::NotSent(e)) => {
                st.pending_tx = None;
                let _ = st.save(sub_path, false);
                return Err(format!("subscription pull NOT sent: {e}"));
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
                        "subscription pull broadcast uncertain (pending_tx preserved): rpc {code}: {message}"
                    ));
                }
                let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
                let still_unspent = rpc_object_instances(rpc, &st.current_opening_hex)
                    .map(|v| {
                        v.iter().any(|s| {
                            s.slot_index == slot.slot_index && s.creation_id == slot.creation_id
                        })
                    })
                    .unwrap_or(false);
                if not_in_chain && still_unspent {
                    st.pending_tx = None;
                    let _ = st.save(sub_path, false);
                    if is_slot_conflict_error(&message) && attempt + 1 < MAX_SLOT_CONFLICT_RETRIES {
                        exclude_slots.push(succ_slot);
                        exclude_slots.push(pay_slot);
                        continue;
                    }
                    return Err(format!(
                        "node rejected subscription pull (rpc {code}: {message}); pending_tx cleared safely"
                    ));
                }
                return Err(format!(
                    "node returned rpc error ({code}: {message}); pending_tx preserved"
                ));
            }
            Err(e) => return Err(format!("subscription pull broadcast uncertain: {e}")),
        }
    }
    Err("subscription pull failed after exhausting output slot retries".to_string())
}

/// C-2: Explicit payer-side resync of a subscription's successor opening after an independent
/// provider pull mined at `pull_height`. Verifies the derived successor UTXO on-chain before saving.
pub fn sync_subscription_successor(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    pull_height: u64,
) -> Result<SubStatusReport, String> {
    let _lock = lock_vault_file(sub_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = SubscriptionState::load(sub_path)?;
    if st.closed {
        return Err("subscription is already closed".to_string());
    }
    if st.pending_tx.is_some() {
        return Err("subscription has pending_tx; run `sub status` first".to_string());
    }
    let tip = rpc_block_count(rpc).map_err(|e| format!("sub sync blockCount: {e}"))?;
    if tip < st.last_noid_tip {
        return Err(format!(
            "RPC tip regressed from {} to {tip}; refusing sync-successor",
            st.last_noid_tip
        ));
    }
    let cur = st.decode_current_opening()?;
    let succ = derive_subscription_successor(&cur, pull_height, st.period_blocks)?;
    verify_subscription_invariance(&succ, &cur)?;
    let raw = succ
        .to_bytes()
        .map_err(|e| format!("encode derived sub successor: {e:?}"))?;
    let succ_hex = hex::encode(raw);
    let slots = rpc_object_instances(rpc, &succ_hex)
        .map_err(|e| format!("verify derived sub successor on-chain: {e}"))?;
    if slots.is_empty() {
        return Err(format!(
            "no funded subscription successor UTXO found on-chain for pull_height {pull_height}"
        ));
    }
    let [claims, next_due] = subscription_counters(&succ);
    st.current_opening_hex = succ_hex;
    st.current_root_address = succ.root().to_bech32();
    st.claims_paid = claims;
    st.next_due_height = next_due;
    st.tracked_balance_micronoid = checked_slot_sum(&slots)?;
    st.ever_funded = true;
    st.last_scanned_height = None;
    st.last_noid_tip = tip;
    st.save(sub_path, false)?;

    let blocks_until_cancel = st.recover_at.saturating_sub(tip);
    Ok(SubStatusReport {
        ok: true,
        sub_id: st.sub_id,
        label: st.label,
        payer_address: st.payer_address,
        provider_address: st.provider_address,
        current_root_address: st.current_root_address,
        payment_micronoid: st.payment_micronoid,
        period_blocks: st.period_blocks,
        claims_paid: st.claims_paid,
        next_due_height: st.next_due_height,
        recover_at: st.recover_at,
        current_tip: tip,
        blocks_until_cancel,
        can_cancel_now: !st.closed && tip >= st.recover_at && st.tracked_balance_micronoid > 0,
        balance_micronoid: st.tracked_balance_micronoid,
        closed: st.closed,
        pending_txid: None,
        pending_confirmations: None,
        finality_target: NOID_FINALITY_DEPTH,
    })
}
