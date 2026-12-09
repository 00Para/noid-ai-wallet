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

use crate::engine::DEFAULT_LOCK_TIMEOUT;
use crate::fs_hardening::{
    lock_vault_file, read_regular_file_bounded, system_now_unix, validate_canonical_lower_hex,
    write_atomic_0600,
};
use crate::rpc::{
    is_tx_final, rpc_block_count, rpc_epoch_anchor, rpc_estimate_fee, rpc_get_tx,
    rpc_object_instances, rpc_submit_tx_intent, NoidRpc,
};
use crate::secret::{sha256_hex, Passphrase, WalletFile};
use crate::store::{validate_vault_id, MAX_VAULT_STATE_FILE_BYTES};

pub const ESCROW_STATE_SCHEMA: &str = "no1d-agent-escrow-v1";
pub const SUB_STATE_SCHEMA: &str = "no1d-agent-subscription-v1";
const AUTO_SUCCESSOR_SCAN_WINDOW: u64 = 64;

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
    pub pending_tx: Option<PendingContractTx>,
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
}

pub fn create_escrow(req: &CreateEscrowRequest) -> Result<CreateEscrowReport, String> {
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
        pending_tx: None,
    };
    st.save(&req.escrow_path, true)?;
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
}

pub fn status_escrow(
    escrow_path: &Path,
    rpc: Option<&dyn NoidRpc>,
) -> Result<EscrowStatusReport, String> {
    let _lock = lock_vault_file(escrow_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = EscrowState::load(escrow_path)?;
    if let Some(r) = rpc {
        let tip = rpc_block_count(r).map_err(|e| format!("escrow blockCount: {e}"))?;
        if tip < st.last_noid_tip {
            return Err(format!(
                "RPC tip regressed from {} to {tip}; refusing to update escrow state",
                st.last_noid_tip
            ));
        }
        st.last_noid_tip = tip;

        if let Some(pend) = st.pending_tx.clone() {
            if let Some(info) = rpc_get_tx(r, &pend.txid).map_err(|e| format!("getTx: {e}"))? {
                if is_tx_final(&info, tip) {
                    let rem = rpc_object_instances(r, &st.opening_hex)
                        .map_err(|e| format!("getObjectInstances: {e}"))?;
                    st.pending_tx = None;
                    if rem.is_empty() {
                        st.closed = true;
                        st.tracked_balance_micronoid = 0;
                        st.status_label = if pend.action == "refund" {
                            "refunded".to_string()
                        } else {
                            "claimed".to_string()
                        };
                    } else {
                        st.tracked_balance_micronoid = checked_slot_sum(&rem)?;
                    }
                }
            } else if tip >= pend.created_height.saturating_add(NOID_FINALITY_DEPTH) {
                let rem = rpc_object_instances(r, &st.opening_hex)
                    .map_err(|e| format!("reconcile escrow: {e}"))?;
                st.pending_tx = None;
                if rem.is_empty() {
                    st.closed = true;
                    st.tracked_balance_micronoid = 0;
                    st.status_label = "settled_or_claimed".to_string();
                } else {
                    st.tracked_balance_micronoid = checked_slot_sum(&rem)?;
                }
            }
        }

        if !st.closed && st.pending_tx.is_none() {
            let slots = rpc_object_instances(r, &st.opening_hex)
                .map_err(|e| format!("getObjectInstances: {e}"))?;
            let sum = checked_slot_sum(&slots)?;
            let prev_balance = st.tracked_balance_micronoid;
            st.tracked_balance_micronoid = sum;
            if sum > 0 {
                st.status_label = if tip >= st.expiry_height {
                    "expired_refundable".to_string()
                } else {
                    "active_escrow".to_string()
                };
            } else if prev_balance > 0 {
                // Previously funded UTXO is now empty -> settled externally (e.g. payee claimed on-chain)
                st.closed = true;
                st.status_label = "settled_or_claimed".to_string();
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
}

/// Execute either `refund` (payer at/after `expiry_height`) or `claim` (payee before `expiry_height`).
pub fn settle_escrow(
    escrow_path: &Path,
    rpc: &dyn NoidRpc,
    action: &str,
    wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
) -> Result<ContractActionReport, String> {
    if !matches!(action, "refund" | "claim") {
        return Err(format!("invalid escrow action {action:?}"));
    }
    let _lock = lock_vault_file(escrow_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = EscrowState::load(escrow_path)?;
    if st.closed {
        return Err("escrow is already settled and closed".to_string());
    }
    if st.pending_tx.is_some() {
        return Err("escrow settlement is already in flight; run escrow status to sync".to_string());
    }
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    let call_height = tip.saturating_add(1);
    let slots = rpc_object_instances(rpc, &st.opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
    let slot_opt = slots.into_iter().max_by_key(|s| s.amount);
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
        });
    }

    let slot = slot_opt.ok_or_else(|| "no funded escrow UTXO on chain".to_string())?;
    let opening = st.decode_opening()?;
    let anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let out_slot = slot
        .slot_index
        .checked_add(1)
        .ok_or_else(|| "slot_index overflow".to_string())?;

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
        next_opening_hex: None,
        created_at_unix: system_now_unix(),
    });
    st.save(escrow_path, false)?;

    match rpc_submit_tx_intent(rpc, &intent_hex) {
        Ok(node_txid) => {
            if node_txid != local_txid {
                return Err("RPC returned mismatched escrow txid".to_string());
            }
            Ok(ContractActionReport {
                ok: true,
                dry_run: false,
                action: action.to_string(),
                status: "submitted".to_string(),
                txid: Some(local_txid),
                amount_micronoid: proven.swept_amount,
                fee_micronoid: est_fee,
                message: format!("Escrow {action} submitted; awaiting 18-block finality"),
            })
        }
        Err(crate::rpc::RpcError::NotSent(e)) => {
            st.pending_tx = None;
            let _ = st.save(escrow_path, false);
            Err(format!("escrow {action} NOT sent: {e}"))
        }
        Err(e) => Err(format!("escrow {action} broadcast uncertain: {e}")),
    }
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
    pub pending_tx: Option<PendingContractTx>,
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
}

pub fn create_subscription(req: &CreateSubRequest) -> Result<CreateSubReport, String> {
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
        pending_tx: None,
    };
    st.save(&req.sub_path, true)?;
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
}

pub fn status_subscription(
    sub_path: &Path,
    rpc: Option<&dyn NoidRpc>,
) -> Result<SubStatusReport, String> {
    let _lock = lock_vault_file(sub_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = SubscriptionState::load(sub_path)?;
    if let Some(r) = rpc {
        let tip = rpc_block_count(r).map_err(|e| format!("sub blockCount: {e}"))?;
        if tip < st.last_noid_tip {
            return Err(format!(
                "RPC tip regressed from {} to {tip}; refusing to update subscription state",
                st.last_noid_tip
            ));
        }
        st.last_noid_tip = tip;

        if let Some(pend) = st.pending_tx.clone() {
            if let Some(info) = rpc_get_tx(r, &pend.txid).map_err(|e| format!("getTx: {e}"))? {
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
                        st.pending_tx = None;
                    } else {
                        let rem = rpc_object_instances(r, &st.current_opening_hex)
                            .map_err(|e| format!("verify sub close: {e}"))?;
                        st.pending_tx = None;
                        if rem.is_empty() {
                            st.closed = true;
                            st.tracked_balance_micronoid = 0;
                        } else {
                            st.tracked_balance_micronoid = checked_slot_sum(&rem)?;
                        }
                    }
                }
            } else if tip >= pend.created_height.saturating_add(NOID_FINALITY_DEPTH) {
                let succ_exists = if let Some(ref nh) = pend.next_opening_hex {
                    !rpc_object_instances(r, nh)
                        .map_err(|e| format!("reconcile sub successor: {e}"))?
                        .is_empty()
                } else {
                    false
                };
                if !succ_exists {
                    let rem = rpc_object_instances(r, &st.current_opening_hex)
                        .map_err(|e| format!("reconcile sub: {e}"))?;
                    if !rem.is_empty() {
                        st.pending_tx = None;
                    }
                }
            }
        }

        if !st.closed && st.pending_tx.is_none() {
            let slots = rpc_object_instances(r, &st.current_opening_hex)
                .map_err(|e| format!("getObjectInstances: {e}"))?;
            let sum = checked_slot_sum(&slots)?;
            if sum > 0 {
                st.tracked_balance_micronoid = sum;
            } else if st.tracked_balance_micronoid > 0 && tip >= st.next_due_height {
                // C-2: Payer-side automatic successor discovery when provider pulled independently on L1.
                let mut advanced = false;
                let max_h = tip
                    .min(st.next_due_height.saturating_add(AUTO_SUCCESSOR_SCAN_WINDOW))
                    .min(st.recover_at.saturating_sub(1));
                let cur = st.decode_current_opening()?;
                if st.next_due_height <= max_h {
                    for h in st.next_due_height..=max_h {
                        if let Ok(succ) = derive_subscription_successor(&cur, h, st.period_blocks) {
                            if let Ok(raw) = succ.to_bytes() {
                                let succ_hex = hex::encode(raw);
                                let succ_slots = rpc_object_instances(r, &succ_hex)
                                    .map_err(|e| format!("scan sub successor at {h}: {e}"))?;
                                if !succ_slots.is_empty() {
                                    let [claims, next_due] = subscription_counters(&succ);
                                    st.current_opening_hex = succ_hex;
                                    st.current_root_address = succ.root().to_bech32();
                                    st.claims_paid = claims;
                                    st.next_due_height = next_due;
                                    st.tracked_balance_micronoid = checked_slot_sum(&succ_slots)?;
                                    advanced = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if !advanced {
                    st.tracked_balance_micronoid = 0;
                }
            } else {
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
    })
}

/// Payer sweeps remaining unused subscription funds at/after `recover_at`.
pub fn cancel_subscription(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    payer_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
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
    let slots = rpc_object_instances(rpc, &st.current_opening_hex)
        .map_err(|e| format!("getObjectInstances: {e}"))?;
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
            });
        }
        return Err(msg);
    }
    if dry_run {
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
        });
    }

    let slot = slot_opt.ok_or_else(|| "no funded subscription UTXO on chain".to_string())?;
    let opening = st.decode_current_opening()?;
    let anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;
    let out_slot = slot
        .slot_index
        .checked_add(1)
        .ok_or_else(|| "slot_index overflow".to_string())?;
    let (wf, pass) = payer_wallet.ok_or_else(|| "payer wallet & passphrase required".to_string())?;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != st.payer_address {
        return Err("unlocked wallet does not match subscription payer_address".to_string());
    }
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
        next_opening_hex: None,
        created_at_unix: system_now_unix(),
    });
    st.save(sub_path, false)?;

    match rpc_submit_tx_intent(rpc, &intent_hex) {
        Ok(node_txid) => {
            if node_txid != local_txid {
                return Err("RPC returned mismatched subscription cancel txid".to_string());
            }
            Ok(ContractActionReport {
                ok: true,
                dry_run: false,
                action: "cancel".to_string(),
                status: "submitted".to_string(),
                txid: Some(local_txid),
                amount_micronoid: proven.swept_amount,
                fee_micronoid: est_fee,
                message: "Subscription sweep submitted; awaiting 18-block finality".to_string(),
            })
        }
        Err(crate::rpc::RpcError::NotSent(e)) => {
            st.pending_tx = None;
            let _ = st.save(sub_path, false);
            Err(format!("subscription cancel NOT sent: {e}"))
        }
        Err(e) => Err(format!("subscription cancel broadcast uncertain: {e}")),
    }
}

/// Provider pulls ONE exact scheduled payment when `height >= next_due_height`.
pub fn pull_subscription(
    sub_path: &Path,
    rpc: &dyn NoidRpc,
    provider_wallet: (&WalletFile, &Passphrase),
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
    let succ_slot = slot
        .slot_index
        .checked_add(1)
        .ok_or_else(|| "slot_index overflow".to_string())?;
    let pay_slot = slot
        .slot_index
        .checked_add(2)
        .ok_or_else(|| "slot_index overflow".to_string())?;
    let next_cid = slot
        .creation_id
        .checked_add(1)
        .ok_or_else(|| "creation_id overflow".to_string())?;

    let (wf, pass) = provider_wallet;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != st.provider_address {
        return Err("unlocked wallet does not match subscription provider_address".to_string());
    }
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
    st.pending_tx = Some(PendingContractTx {
        action: "pull".to_string(),
        txid: local_txid.clone(),
        intent_hex: intent_hex.clone(),
        amount_micronoid: st.payment_micronoid,
        fee_micronoid: est_fee,
        created_height: call_height,
        next_opening_hex: Some(next_op_hex),
        created_at_unix: system_now_unix(),
    });
    st.save(sub_path, false)?;

    match rpc_submit_tx_intent(rpc, &intent_hex) {
        Ok(node_txid) => {
            if node_txid != local_txid {
                return Err("RPC returned mismatched subscription pull txid".to_string());
            }
            Ok(ContractActionReport {
                ok: true,
                dry_run: false,
                action: "pull".to_string(),
                status: "submitted".to_string(),
                txid: Some(local_txid),
                amount_micronoid: st.payment_micronoid,
                fee_micronoid: est_fee,
                message: "Subscription payment pull submitted; awaiting 18-block finality".to_string(),
            })
        }
        Err(crate::rpc::RpcError::NotSent(e)) => {
            st.pending_tx = None;
            let _ = st.save(sub_path, false);
            Err(format!("subscription pull NOT sent: {e}"))
        }
        Err(e) => Err(format!("subscription pull broadcast uncertain: {e}")),
    }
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
    })
}
