//! Paranoid Mode Time-Locked Bunker (`timelocked_vault`) lifecycle & encrypted `.no1dbackup`.
//!
//! Security properties:
//! - Locks funds in Parano1d L1's native `timelocked_vault(owner, unlock_height, max_fee)`.
//! - Zero early unlock — even by `owner` — until `height >= unlock_height`.
//! - Persists the 699-byte `ObjectOpening` in `0600` atomic `bunker.json` AND mandatory
//!   Argon2id + XChaCha20-Poly1305 `.no1dbackup` BEFORE showing the deposit address (fail-closed!).

use std::path::{Path, PathBuf};

use noid_tx::experimental_object::ObjectOpening;
use noid_tx::TxInput;
use noid_vault_core::{
    build_paranoid_bunker, check_bunker_opening, encode_vault_intent, parse_noid_address,
    prove_bunker_unlock, BunkerSanityReport, ParanoidBunkerParams, MIN_CLOSE_FEE,
    MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY, MM_VAULT_OPENING_BYTES, NOID_FINALITY_DEPTH,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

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
use crate::secret::{
    open_bytes, seal_bytes, sha256_hex, KdfParams, Passphrase, SealedBlob, WalletFile,
};
use crate::store::{validate_vault_id, MAX_VAULT_STATE_FILE_BYTES};

pub const BUNKER_STATE_SCHEMA: &str = "no1d-paranoid-bunker-v1";
pub const BUNKER_BACKUP_KIND: &str = "no1d-paranoid-bunker-backup";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingBunkerUnlock {
    pub txid: String,
    pub intent_hex: String,
    pub amount_micronoid: u64,
    pub fee_micronoid: u64,
    pub created_height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_height: Option<u64>,
    pub created_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BunkerState {
    pub schema: String,
    pub bunker_id: String,
    pub label: String,
    pub owner_address: String,
    pub unlock_height: u64,
    pub max_fee_micronoid: u64,
    pub root_address: String,
    pub opening_hex: String,
    pub opening_sha256: String,
    pub tracked_balance_micronoid: u64,
    pub last_noid_tip: u64,
    pub closed: bool,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_unlock: Option<PendingBunkerUnlock>,
}

impl BunkerState {
    pub fn decode_opening(&self) -> Result<ObjectOpening, String> {
        let bytes = validate_canonical_lower_hex(
            "bunker.opening_hex",
            &self.opening_hex,
            MM_VAULT_OPENING_BYTES,
        )?;
        let opening = ObjectOpening::from_bytes(&bytes)
            .map_err(|e| format!("decode bunker opening: {e:?}"))?;
        check_bunker_opening(&opening)?;
        Ok(opening)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != BUNKER_STATE_SCHEMA {
            return Err(format!("unsupported bunker schema {}", self.schema));
        }
        validate_vault_id(&self.bunker_id)?;
        let owner = parse_noid_address(&self.owner_address)?;
        let opening = self.decode_opening()?;
        let expected = build_paranoid_bunker(
            &ParanoidBunkerParams {
                owner,
                unlock_height: self.unlock_height,
                max_fee_micronoid: self.max_fee_micronoid,
            },
            true,
        )?
        .0;
        let raw = opening
            .to_bytes()
            .map_err(|e| format!("encode bunker opening: {e:?}"))?;
        if raw != *expected.opening_bytes() {
            return Err("bunker opening does not match recorded parameters".to_string());
        }
        if opening.root().to_bech32() != self.root_address {
            return Err("bunker root_address mismatch".to_string());
        }
        if sha256_hex(&raw) != self.opening_sha256 {
            return Err("bunker opening_sha256 mismatch".to_string());
        }
        Ok(())
    }

    pub fn save(&self, path: &Path, no_overwrite: bool) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self).map_err(|e| format!("serialize bunker: {e}"))?;
        write_atomic_0600(path, &data, no_overwrite)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_VAULT_STATE_FILE_BYTES, true)?;
        let st: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse bunker {}: {e}", path.display()))?;
        st.validate()?;
        Ok(st)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BunkerBackupOuter {
    no1d_ai_wallet_backup: u32,
    kind: String,
    bunker_id: String,
    made_at_unix: u64,
    sha256: String,
    sealed: SealedBlob,
}

fn pack_and_verify_bunker_backup(
    state: &BunkerState,
    out: &Path,
    passphrase: &Passphrase,
    kdf_params: KdfParams,
) -> Result<String, String> {
    let plain = serde_json::to_vec(state).map_err(|e| format!("serialize bunker backup: {e}"))?;
    let label = format!("bunker-backup-v1:{}", state.bunker_id);
    let sealed = seal_bytes(&label, &plain, passphrase, kdf_params)?;
    let canon = serde_json::to_vec(&sealed).map_err(|e| format!("canonical sealed: {e}"))?;
    let digest = sha256_hex(&canon);
    let outer = BunkerBackupOuter {
        no1d_ai_wallet_backup: 1,
        kind: BUNKER_BACKUP_KIND.to_string(),
        bunker_id: state.bunker_id.clone(),
        made_at_unix: system_now_unix(),
        sha256: digest.clone(),
        sealed,
    };
    let bytes = serde_json::to_vec_pretty(&outer).map_err(|e| format!("outer bunker backup: {e}"))?;
    write_atomic_0600(out, &bytes, false)?;

    // Self-verify round-trip immediately (fail-closed!).
    let read_back = read_regular_file_bounded(out, MAX_VAULT_STATE_FILE_BYTES, false)?;
    let parsed: BunkerBackupOuter =
        serde_json::from_slice(&read_back).map_err(|e| format!("verify bunker backup: {e}"))?;
    let opened = open_bytes(&parsed.sealed, &label, passphrase)?;
    let verified: BunkerState =
        serde_json::from_slice(&opened).map_err(|e| format!("verify bunker payload: {e}"))?;
    verified.validate()?;
    Ok(digest)
}

#[derive(Clone, Debug)]
pub struct CreateBunkerRequest {
    pub bunker_path: PathBuf,
    pub bunker_id: String,
    pub label: String,
    pub owner_address: String,
    pub unlock_height: u64,
    pub max_fee_micronoid: u64,
    pub allow_low_occupancy_fee: bool,
    pub backup_out: Option<PathBuf>,
    pub backup_passphrase: Option<Passphrase>,
    pub kdf_params: KdfParams,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateBunkerReport {
    pub ok: bool,
    pub bunker_id: String,
    pub label: String,
    pub owner_address: String,
    pub root_address: String,
    pub unlock_height: u64,
    pub opening_sha256: String,
    pub sanity: BunkerSanityReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_sha256: Option<String>,
}

pub fn create_bunker(req: &CreateBunkerRequest) -> Result<CreateBunkerReport, String> {
    validate_vault_id(&req.bunker_id)?;
    if req.backup_out.is_some() && req.backup_passphrase.is_none() {
        return Err("backup_passphrase required when backup_out is set".to_string());
    }
    let owner = parse_noid_address(&req.owner_address)?;
    let max_fee = if req.max_fee_micronoid == 0 {
        MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
    } else {
        req.max_fee_micronoid
    };
    let (compiled, sanity) = build_paranoid_bunker(
        &ParanoidBunkerParams {
            owner,
            unlock_height: req.unlock_height,
            max_fee_micronoid: max_fee,
        },
        req.allow_low_occupancy_fee,
    )?;
    let opening_hex = hex::encode(compiled.opening_bytes());
    let opening_sha256 = sha256_hex(compiled.opening_bytes());
    let root = compiled.root_address().to_bech32();
    let now = system_now_unix();

    let state = BunkerState {
        schema: BUNKER_STATE_SCHEMA.to_string(),
        bunker_id: req.bunker_id.clone(),
        label: if req.label.trim().is_empty() {
            "Paranoid Bunker".to_string()
        } else {
            req.label.trim().to_string()
        },
        owner_address: owner.to_bech32(),
        unlock_height: req.unlock_height,
        max_fee_micronoid: max_fee,
        root_address: root.clone(),
        opening_hex,
        opening_sha256: opening_sha256.clone(),
        tracked_balance_micronoid: 0,
        last_noid_tip: 0,
        closed: false,
        created_at_unix: now,
        pending_unlock: None,
    };

    state.save(&req.bunker_path, true)?;

    let backup_sha256 = if let Some(out) = &req.backup_out {
        let pass = req.backup_passphrase.as_ref().unwrap();
        match pack_and_verify_bunker_backup(&state, out, pass, req.kdf_params) {
            Ok(d) => Some(d),
            Err(e) => {
                let _ = std::fs::remove_file(&req.bunker_path);
                return Err(format!("mandatory bunker .no1dbackup failed: {e}"));
            }
        }
    } else {
        None
    };

    Ok(CreateBunkerReport {
        ok: true,
        bunker_id: state.bunker_id,
        label: state.label,
        owner_address: state.owner_address,
        root_address: root,
        unlock_height: state.unlock_height,
        opening_sha256,
        sanity,
        backup_sha256,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BunkerStatusReport {
    pub ok: bool,
    pub bunker_id: String,
    pub label: String,
    pub owner_address: String,
    pub root_address: String,
    pub unlock_height: u64,
    pub current_tip: u64,
    pub blocks_remaining: u64,
    pub can_unlock_now: bool,
    pub balance_micronoid: u64,
    pub closed: bool,
    pub pending_txid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_confirmations: Option<u64>,
    pub finality_target: u64,
}

pub fn status_bunker(
    bunker_path: &Path,
    rpc: Option<&dyn NoidRpc>,
) -> Result<BunkerStatusReport, String> {
    let _lock = lock_vault_file(bunker_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = BunkerState::load(bunker_path)?;
    let mut pending_confirmations: Option<u64> = None;
    if let Some(r) = rpc {
        let tip = rpc_block_count(r).map_err(|e| format!("bunker blockCount: {e}"))?;
        // L-13: Guard against RPC tip regression.
        if tip < st.last_noid_tip {
            return Err(format!(
                "RPC tip regressed from {} to {tip}; refusing to update bunker state",
                st.last_noid_tip
            ));
        }
        st.last_noid_tip = tip;

        if let Some(mut pend) = st.pending_unlock.clone() {
            if let Some(info) = rpc_get_tx(r, &pend.txid).map_err(|e| format!("getTx: {e}"))? {
                let canonical = is_tx_canonical(r, &info)
                    .map_err(|e| format!("bunker blockHash check: {e}"))?;
                if info.confirmed && canonical {
                    pend.inclusion_height = info.inclusion_height;
                    pending_confirmations = Some(tx_confirmations(&info, tip));
                    if is_tx_final(&info, tip) {
                        let rem = rpc_object_instances(r, &st.opening_hex)
                            .map_err(|e| format!("getObjectInstances: {e}"))?;
                        st.pending_unlock = None;
                        pending_confirmations = None;
                        if rem.is_empty() {
                            st.closed = true;
                            st.tracked_balance_micronoid = 0;
                        } else {
                            st.tracked_balance_micronoid = rem.iter().map(|s| s.amount).sum();
                        }
                    } else {
                        st.pending_unlock = Some(pend);
                    }
                } else {
                    if info.confirmed && !canonical {
                        pend.inclusion_height = None;
                        st.pending_unlock = Some(pend);
                    }
                    pending_confirmations = Some(0);
                }
            } else if tip >= pend.created_height.saturating_add(NOID_FINALITY_DEPTH)
                && pend
                    .inclusion_height
                    .is_none_or(|inc| tip >= inc.saturating_add(NOID_FINALITY_DEPTH - 1))
            {
                // H-2: Never clear pending unlock while it is still live in mempool.
                let in_mempool = rpc_tx_in_mempool(r, &pend.txid)
                    .map_err(|e| format!("bunker getMempoolEntry: {e}"))?;
                if in_mempool != Some(true) {
                    let rem = rpc_object_instances(r, &st.opening_hex)
                        .map_err(|e| format!("reconcile bunker: {e}"))?;
                    st.pending_unlock = None;
                    if rem.is_empty() {
                        // H-1 / L-13: Tx pruned after ~42 blocks and bunker UTXO is gone -> closed!
                        st.closed = true;
                        st.tracked_balance_micronoid = 0;
                    } else {
                        st.tracked_balance_micronoid = rem.iter().map(|s| s.amount).sum();
                    }
                } else {
                    pending_confirmations = Some(0);
                }
            } else {
                pending_confirmations = Some(0);
            }
        }

        if !st.closed && st.pending_unlock.is_none() {
            let slots = rpc_object_instances(r, &st.opening_hex)
                .map_err(|e| format!("getObjectInstances: {e}"))?;
            st.tracked_balance_micronoid = slots.iter().map(|s| s.amount).sum();
        }
        st.save(bunker_path, false)?;
    }

    let tip = st.last_noid_tip;
    let blocks_remaining = st.unlock_height.saturating_sub(tip);
    Ok(BunkerStatusReport {
        ok: true,
        bunker_id: st.bunker_id,
        label: st.label,
        owner_address: st.owner_address,
        root_address: st.root_address,
        unlock_height: st.unlock_height,
        current_tip: tip,
        blocks_remaining,
        can_unlock_now: !st.closed && tip >= st.unlock_height,
        balance_micronoid: st.tracked_balance_micronoid,
        closed: st.closed,
        pending_txid: st.pending_unlock.map(|p| p.txid),
        pending_confirmations,
        finality_target: NOID_FINALITY_DEPTH,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BunkerUnlockReport {
    pub ok: bool,
    pub dry_run: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub owner_address: String,
    pub current_tip: u64,
    pub unlock_height: u64,
    pub blocks_remaining: u64,
    pub balance_micronoid: u64,
    pub fee_micronoid: u64,
    pub sweep_payout_micronoid: u64,
    pub message: String,
}

pub fn unlock_bunker(
    bunker_path: &Path,
    rpc: &dyn NoidRpc,
    owner_wallet: Option<(&WalletFile, &Passphrase)>,
    dry_run: bool,
) -> Result<BunkerUnlockReport, String> {
    let _lock = lock_vault_file(bunker_path, DEFAULT_LOCK_TIMEOUT)?;
    let mut st = BunkerState::load(bunker_path)?;
    if st.closed {
        return Err("bunker is already unlocked and closed".to_string());
    }
    if st.pending_unlock.is_some() {
        return Err("bunker unlock is already in flight; run bunker status to sync".to_string());
    }
    let tip = rpc_block_count(rpc).map_err(|e| format!("blockCount: {e}"))?;
    if tip < st.last_noid_tip {
        return Err(format!(
            "RPC tip regressed from {} to {tip}; refusing bunker unlock",
            st.last_noid_tip
        ));
    }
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
            "network close fee ({est_fee} μNOID) exceeds bunker max_fee ({})",
            st.max_fee_micronoid
        ));
    }
    let sweep = balance.saturating_sub(est_fee);

    if call_height < st.unlock_height {
        let rem = st.unlock_height - call_height;
        let msg = format!(
            "Paranoid Bunker is consensus-locked until block {} ({rem} blocks remaining; zero early exit)",
            st.unlock_height
        );
        if dry_run {
            return Ok(BunkerUnlockReport {
                ok: false,
                dry_run: true,
                status: "locked".to_string(),
                txid: None,
                owner_address: st.owner_address,
                current_tip: tip,
                unlock_height: st.unlock_height,
                blocks_remaining: rem,
                balance_micronoid: balance,
                fee_micronoid: est_fee,
                sweep_payout_micronoid: sweep,
                message: msg,
            });
        }
        return Err(msg);
    }

    if dry_run {
        return Ok(BunkerUnlockReport {
            ok: true,
            dry_run: true,
            status: "ready_to_unlock".to_string(),
            txid: None,
            owner_address: st.owner_address,
            current_tip: tip,
            unlock_height: st.unlock_height,
            blocks_remaining: 0,
            balance_micronoid: balance,
            fee_micronoid: est_fee,
            sweep_payout_micronoid: sweep,
            message: format!("Unlocked! Ready to sweep {sweep} μNOID (fee {est_fee}) to owner."),
        });
    }

    let slot = slot_opt.ok_or_else(|| "no funded bunker UTXO on chain".to_string())?;
    let opening = st.decode_opening()?;
    let anchor = rpc_epoch_anchor(rpc).map_err(|e| format!("getEpochAnchor: {e}"))?;

    let (wf, pass) = owner_wallet.ok_or_else(|| "owner wallet & passphrase required".to_string())?;
    let wkey = wf.unlock(pass)?;
    if wkey.address().to_bech32() != st.owner_address {
        return Err("unlocked wallet does not match bunker owner_address".to_string());
    }

    // C-3: Non-adjacent empty output slot allocation with automatic retry on slot conflict.
    let mut exclude_slots: Vec<u32> = Vec::new();
    for attempt in 0..MAX_SLOT_CONFLICT_RETRIES {
        let picked = pick_output_slots(rpc, 1, slot.slot_index, &exclude_slots, attempt)?;
        let out_slot = picked[0];

        let mut secret: Zeroizing<[u8; 32]> = wkey.spend_secret();
        let proven = prove_bunker_unlock(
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
        st.pending_unlock = Some(PendingBunkerUnlock {
            txid: local_txid.clone(),
            intent_hex: intent_hex.clone(),
            amount_micronoid: proven.swept_amount,
            fee_micronoid: est_fee,
            created_height: call_height,
            inclusion_height: None,
            created_at_unix: system_now_unix(),
        });
        st.save(bunker_path, false)?;

        match rpc_submit_tx_intent(rpc, &intent_hex) {
            Ok(node_txid) => {
                if node_txid != local_txid {
                    return Err("RPC returned mismatched bunker unlock txid".to_string());
                }
                return Ok(BunkerUnlockReport {
                    ok: true,
                    dry_run: false,
                    status: "submitted".to_string(),
                    txid: Some(local_txid),
                    owner_address: st.owner_address,
                    current_tip: tip,
                    unlock_height: st.unlock_height,
                    blocks_remaining: 0,
                    balance_micronoid: slot.amount,
                    fee_micronoid: est_fee,
                    sweep_payout_micronoid: proven.swept_amount,
                    message: "Paranoid Bunker unlock submitted; awaiting 18-block finality"
                        .to_string(),
                });
            }
            Err(RpcError::NotSent(e)) => {
                st.pending_unlock = None;
                let _ = st.save(bunker_path, false);
                return Err(format!("bunker unlock was NOT sent: {e}"));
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
                        "bunker unlock broadcast uncertain (pending_unlock preserved): rpc {code}: {message}"
                    ));
                }
                let not_in_chain = matches!(rpc_get_tx(rpc, &local_txid), Ok(None));
                let still_unspent = rpc_object_instances(rpc, &st.opening_hex)
                    .map(|v| v.iter().any(|s| s.slot_index == slot.slot_index && s.creation_id == slot.creation_id))
                    .unwrap_or(false);
                if not_in_chain && still_unspent {
                    st.pending_unlock = None;
                    let _ = st.save(bunker_path, false);
                    if is_slot_conflict_error(&message) && attempt + 1 < MAX_SLOT_CONFLICT_RETRIES {
                        exclude_slots.push(out_slot);
                        continue;
                    }
                    return Err(format!(
                        "node rejected bunker unlock (rpc {code}: {message}); pending_unlock cleared safely"
                    ));
                }
                return Err(format!(
                    "node returned rpc error ({code}: {message}); pending_unlock preserved"
                ));
            }
            Err(e) => return Err(format!("bunker unlock broadcast uncertain: {e}")),
        }
    }
    Err("bunker unlock failed after exhausting output slot retries".to_string())
}
