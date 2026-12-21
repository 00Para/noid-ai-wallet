//! Comprehensive real-RPC regression test suite for NOID AI Wallet v1.0.3 (Report 18 fixes).
//!
//! Uses exact Parano1d v2.1.0 wire types:
//! - `SlotInfo` (`value`, `empty`, `creation_id`, `slot_index`, `owner`)
//! - `ObjectInstances` (`address`, `height`, `tip_hash`, `slots`, `next_slot`)
//! - `TxInfo` (`tx_hash`, `height`, `block_hash`, `tx_position` — NO `confirmations` or `confirmed`)
//! - `FeeEstimate` (`n_inputs`, `n_outputs`, `fee_micronoid`)
//! - `paranoid_getMempoolEntry`, `paranoid_getSlotHintsSalted`, `paranoid_getBlockHash`
//! - Real 42-block `getTx` pruning and strict output slot occupancy enforcement.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use noid_tx::experimental_object::integer_program::pack_state;
use noid_tx::experimental_object::ObjectOpening;
use noid_vault_cli::backup::{
    open_and_validate_backup, pack_backup, restore_backup, verify_backup, MAX_BACKUP_PLAIN_BYTES,
    MAX_BACKUP_VAULT_HISTORY,
};
use noid_vault_cli::bunker::{create_bunker, status_bunker, unlock_bunker, CreateBunkerRequest};
use noid_vault_cli::cli::run_cli;
use noid_vault_cli::contracts::{
    cancel_subscription, cancel_subscription_with_backup, create_escrow,
    create_escrow_with_backup, create_subscription, create_subscription_with_backup,
    pull_subscription, pull_subscription_with_backup, settle_escrow, settle_escrow_with_backup,
    status_escrow, status_subscription, CreateEscrowRequest, CreateSubRequest, EscrowState,
    SubscriptionState,
};
use noid_vault_cli::engine::{
    create_vault, pay_from_vault, pay_from_vault_with_backup, recover_vault,
    recover_vault_with_options, sync_vault, CreateVaultRequest, PayRequest,
};
use noid_vault_cli::policy::HostPolicy;
use noid_vault_cli::rpc::{
    dual_rpc_get_tx, dual_rpc_object_instances, is_slot_conflict_error,
    parse_http_json_rpc_response, rpc_get_tx, rpc_object_instances, NoidRpc, RpcError,
};
use noid_vault_cli::secret::{sha256_hex, KdfParams, Passphrase, WalletFile, WalletKey};
use noid_vault_cli::store::{
    audit_log_path, opening_bytes, opening_to_hex, repair_successor_log, successor_log_path,
    verify_successor_log_intact, AgentVaultState, PastRootRecord, SuccessorLogEntry, VaultReceipt,
    VaultTxKind, MAX_VAULT_STATE_FILE_BYTES, SUCCESSOR_LOG_SCHEMA,
};
use noid_vault_core::{
    addr, decode_and_verify_intent, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY as FEE,
    NOID_FINALITY_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// Verbatim Parano1d v2.1.0 RPC wire types
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SlotInfo {
    slot_index: u32,
    value: u64,
    creation_id: u64,
    owner: String,
    empty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObjectInstances {
    address: String,
    height: u64,
    tip_hash: String,
    slots: Vec<SlotInfo>,
    next_slot: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxInfo {
    tx_hash: String,
    height: u64,
    block_hash: String,
    tx_position: u32,
}

#[derive(Clone)]
struct Slot {
    cid: u64,
    value: u64,
    owner: String,
}

struct Chain {
    tip: u64,
    slots: HashMap<u32, Slot>,
    /// txid -> (height, block_hash, tx_position)
    txs: HashMap<String, (u64, String, u32)>,
    /// height -> canonical block hash
    block_hashes: HashMap<u64, String>,
    pool: Vec<(Vec<u8>, String)>,
    cid: u64,
    hold: bool,
    notsent: bool,
    hide: bool,
    /// When > 0, getSlotHintsSalted returns deliberately occupied slots for the first N calls
    /// to verify the C-3 conflict retry loop!
    poison_hints_remaining: usize,
    /// Include a synthetic `empty: true` slot in ObjectInstances to verify C-1 ignores tombstones.
    inject_empty_tombstone: bool,
    /// When true, `paranoid_getTx` always returns null (simulating pruned/missing tx lookup).
    hide_get_tx: bool,
    /// Count of `paranoid_getObjectInstances` RPC calls made against this node.
    get_object_instances_calls: usize,
    /// Count of `consensus: SlotConflict` rejections returned by `paranoid_submitTxIntent`.
    slot_conflict_rejections: usize,
}

#[derive(Clone)]
struct RealV210Node(Arc<Mutex<Chain>>);

impl RealV210Node {
    fn new(tip: u64) -> Self {
        Self(Arc::new(Mutex::new(Chain {
            tip,
            slots: HashMap::new(),
            txs: HashMap::new(),
            block_hashes: HashMap::new(),
            pool: Vec::new(),
            cid: 1,
            hold: false,
            notsent: false,
            hide: false,
            poison_hints_remaining: 0,
            inject_empty_tombstone: true,
            hide_get_tx: false,
            get_object_instances_calls: 0,
            slot_conflict_rejections: 0,
        })))
    }

    fn put(&self, slot: u32, owner: &str, value: u64) {
        let mut c = self.0.lock().unwrap();
        c.cid += 1;
        let cid = c.cid;
        c.slots.insert(
            slot,
            Slot {
                cid,
                value,
                owner: owner.to_string(),
            },
        );
    }

    fn owned(&self, owner: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .slots
            .values()
            .filter(|s| s.owner == owner)
            .map(|s| s.value)
            .sum()
    }

    fn hold(&self, h: bool) {
        self.0.lock().unwrap().hold = h;
    }

    fn set_tip(&self, tip: u64) {
        self.0.lock().unwrap().tip = tip;
    }

    fn set_block_hash(&self, height: u64, hash: String) {
        self.0.lock().unwrap().block_hashes.insert(height, hash);
    }

    fn mine(&self, n: u64) {
        for _ in 0..n {
            let mut c = self.0.lock().unwrap();
            c.tip += 1;
            let h = c.tip;
            let bh = format!("{:064x}", h);
            c.block_hashes.entry(h).or_insert_with(|| bh.clone());
            if c.hold {
                continue;
            }
            let pool = std::mem::take(&mut c.pool);
            let mut keep = Vec::new();
            for (raw, txid) in pool {
                match check(&c, &raw, h) {
                    Ok(()) => apply(&mut c, &raw, &txid, h, &bh),
                    Err(_) => keep.push((raw, txid)),
                }
            }
            c.pool = keep;
        }
    }
}

fn check(c: &Chain, raw: &[u8], h: u64) -> Result<(), String> {
    let (i, _) = decode_and_verify_intent(raw, h)?;
    let p = &i.spend.pages[0];
    let root = i.opening.root().to_bech32();
    let inp: Vec<_> = p.body.inputs.iter().filter(|x| x.amount > 0).collect();
    for x in &inp {
        match c.slots.get(&x.slot_index) {
            Some(s) if s.cid == x.creation_id && s.value == x.amount && s.owner == root => {}
            _ => return Err("input spent or unknown".into()),
        }
    }
    for o in p.body.outputs.iter().filter(|o| o.amount > 0) {
        if c.slots.contains_key(&o.slot_index) {
            return Err("consensus: SlotConflict".to_string());
        }
    }
    Ok(())
}

fn apply(c: &mut Chain, raw: &[u8], txid: &str, h: u64, bh: &str) {
    let (i, _) = decode_and_verify_intent(raw, h).unwrap();
    let p = &i.spend.pages[0];
    for x in p.body.inputs.iter().filter(|x| x.amount > 0) {
        c.slots.remove(&x.slot_index);
    }
    for o in p.body.outputs.iter().filter(|o| o.amount > 0) {
        c.cid += 1;
        let cid = c.cid;
        c.slots.insert(
            o.slot_index,
            Slot {
                cid,
                value: o.amount,
                owner: o.owner.to_bech32(),
            },
        );
    }
    c.txs.insert(txid.to_string(), (h, bh.to_string(), 1));
}

impl NoidRpc for RealV210Node {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let mut c = self.0.lock().unwrap();
        match method {
            "paranoid_blockCount" => Ok(json!(c.tip)),
            "paranoid_getEpochAnchor" => Ok(json!("44".repeat(32))),
            "paranoid_estimateFeeDetailed" => {
                let n_in = params.get(0).and_then(|v| v.as_u64()).unwrap_or(1);
                let n_out = params.get(1).and_then(|v| v.as_u64()).unwrap_or(2);
                let fee_micronoid = if n_out >= 2 { 12_500 } else { 5_800 };
                Ok(json!({
                    "n_inputs": n_in,
                    "n_outputs": n_out,
                    "fee_micronoid": fee_micronoid
                }))
            }
            "paranoid_getObjectInstances" => {
                c.get_object_instances_calls += 1;
                let raw = hex::decode(params[0].as_str().unwrap()).unwrap();
                let root = ObjectOpening::from_bytes(&raw).unwrap().root().to_bech32();
                let mut v: Vec<(u32, Slot)> = if c.hide && c.pool.is_empty() {
                    vec![]
                } else {
                    c.slots
                        .iter()
                        .filter(|(_, s)| s.owner == root)
                        .map(|(i, s)| (*i, s.clone()))
                        .collect()
                };
                v.sort_by_key(|x| x.0);
                let mut slots: Vec<SlotInfo> = v
                    .into_iter()
                    .map(|(i, s)| SlotInfo {
                        slot_index: i,
                        value: s.value,
                        creation_id: s.cid,
                        owner: root.clone(),
                        empty: false,
                    })
                    .collect();
                if c.inject_empty_tombstone {
                    slots.push(SlotInfo {
                        slot_index: 999_999,
                        value: 777_777_777,
                        creation_id: 0,
                        owner: root.clone(),
                        empty: true,
                    });
                }
                Ok(serde_json::to_value(ObjectInstances {
                    address: root,
                    height: c.tip,
                    tip_hash: format!("{:064x}", c.tip),
                    slots,
                    next_slot: None,
                })
                .unwrap())
            }
            "paranoid_getTx" => {
                if c.hide_get_tx {
                    return Ok(Value::Null);
                }
                let t = params[0].as_str().unwrap();
                match c.txs.get(t) {
                    Some((h, bh, pos)) if c.tip.saturating_sub(*h) < 42 => {
                        Ok(serde_json::to_value(TxInfo {
                            tx_hash: t.to_string(),
                            height: *h,
                            block_hash: bh.clone(),
                            tx_position: *pos,
                        })
                        .unwrap())
                    }
                    _ => Ok(Value::Null),
                }
            }
            "paranoid_getBlockHash" => {
                let h = params[0].as_u64().unwrap();
                if h > c.tip {
                    Ok(Value::Null)
                } else {
                    let bh = c
                        .block_hashes
                        .get(&h)
                        .cloned()
                        .unwrap_or_else(|| format!("{:064x}", h));
                    Ok(json!(bh))
                }
            }
            "paranoid_getMempoolEntry" => {
                let t = params[0].as_str().unwrap();
                if c.pool.iter().any(|(_, id)| id == t) {
                    Ok(json!({
                        "tx_hash": t,
                        "fee_micronoid": 5800,
                        "fee_rate": 1000,
                        "n_inputs": 1,
                        "n_outputs": 2,
                        "page_count": 1,
                        "minimum_proof_class": "b16",
                        "requires_b255_miner": false,
                        "admitted_height": c.tip,
                        "has_authorization": true,
                        "contract_opening_hex": null
                    }))
                } else {
                    Ok(Value::Null)
                }
            }
            "paranoid_getSlotHintsSalted" | "paranoid_getSlotHints" => {
                let count = params.get(0).and_then(|v| v.as_u64()).unwrap_or(16) as usize;
                if c.poison_hints_remaining > 0 {
                    c.poison_hints_remaining -= 1;
                    // Return occupied slots on purpose to exercise C-3 retry loop!
                    let mut occ: Vec<u32> = c.slots.keys().copied().collect();
                    occ.sort();
                    if occ.len() >= 2 {
                        return Ok(json!(occ));
                    }
                }
                let mut hints = Vec::with_capacity(count);
                let salt_seed: u32 = params
                    .get(1)
                    .and_then(|v| v.as_str())
                    .and_then(|s| u32::from_str_radix(&s[..8.min(s.len())], 16).ok())
                    .unwrap_or(10_000);
                let mut cand = 10_000 + (salt_seed % 500_000);
                while hints.len() < count {
                    if !c.slots.contains_key(&cand) {
                        hints.push(cand);
                    }
                    cand = cand.wrapping_add(7);
                }
                Ok(json!(hints))
            }
            "paranoid_submitTxIntent" => {
                if c.notsent {
                    return Err(RpcError::NotSent("connection refused".into()));
                }
                let raw = hex::decode(params[0].as_str().unwrap()).unwrap();
                let (_, txid) = decode_and_verify_intent(&raw, c.tip + 1).map_err(|e| {
                    RpcError::Remote {
                        code: -32000,
                        message: e,
                    }
                })?;
                if let Err(e) = check(&c, &raw, c.tip + 1) {
                    if e == "consensus: SlotConflict" {
                        c.slot_conflict_rejections += 1;
                    }
                    return Err(RpcError::Remote {
                        code: -32000,
                        message: e,
                    });
                }
                c.pool.push((raw, txid.clone()));
                Ok(json!(txid))
            }
            _ => Err(RpcError::Remote {
                code: -32601,
                message: "method not found".into(),
            }),
        }
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    vault: PathBuf,
    backup: PathBuf,
    hot: WalletFile,
    cold: WalletFile,
    pass: Passphrase,
    root: String,
}

fn setup() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let pass = Passphrase::new("audit18-test-passphrase-1".into()).unwrap();
    let mk_key = |role: &str| {
        WalletFile::seal_key(
            role,
            &WalletKey::generate().unwrap(),
            &pass,
            KdfParams::fast_for_tests(),
        )
        .unwrap()
    };
    let (hot, cold) = (mk_key("spending"), mk_key("recovery"));
    let vault = dir.path().join("a.vault.json");
    let backup = dir.path().join("a.no1dbackup");
    let rep = create_vault(&CreateVaultRequest {
        vault_path: vault.clone(),
        vault_id: "a".into(),
        label: "a".into(),
        spending_key: hot.address.clone(),
        recovery_key: cold.address.clone(),
        payout_recipient: None,
        start_height: 300_000,
        period_blocks: 288,
        budget_micronoid: 50_000_000,
        max_payout_micronoid: 50_000_000,
        min_retained_micronoid: 10_000_000,
        recover_at: 301_000,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
        backup_out: Some(backup.clone()),
        backup_passphrase: Some(pass.clone()),
        kdf_params: KdfParams::fast_for_tests(),
    })
    .unwrap();
    Fixture {
        _dir: dir,
        vault,
        backup,
        hot,
        cold,
        pass,
        root: rep.root_address,
    }
}

fn vendor() -> String {
    addr([0x33; 32]).to_bech32()
}

fn pay_req(w: &Fixture, amt: u64, allow_multi_utxo: bool) -> PayRequest {
    PayRequest {
        vault_path: w.vault.clone(),
        to: vendor(),
        amount_micronoid: amt,
        memo: "m".into(),
        dry_run: false,
        human_approved: false,
        retry_pending: false,
        enforce_tripwire: true,
        contract_file: None,
        allow_multi_utxo,
    }
}

#[test]
fn t01_real_v210_rpc_shape_sync_pay_recover_and_fee() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    assert_eq!(sync_vault(&w.vault, &n, None).unwrap().balance_micronoid, 0);

    // Fund with 5,000 NOID (mock also injects an empty:true tombstone that must be ignored!)
    n.put(10, &w.root, 5_000_000_000);
    let s = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s.balance_micronoid, 5_000_000_000);

    // Pay succeeds using real FeeEstimate.fee_micronoid (12,500 > 9,000 floor) & SlotInfo.value!
    let p = pay_from_vault_with_backup(
        &pay_req(&w, 1_000_000, false),
        &n,
        Some((&w.hot, &w.pass)),
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(p.ok);
    assert_eq!(p.status, "submitted");
    assert_eq!(p.fee_micronoid, 12_500);
    assert!(p.backup_refreshed);

    n.mine(20);
    let s2 = sync_vault(&w.vault, &n, None).unwrap();
    assert!(!s2.busy);
    assert_eq!(s2.reconciled_action.as_deref(), Some("finalized_pay"));
    assert_eq!(s2.balance_micronoid, 5_000_000_000 - 1_000_000 - 12_500);

    // Cold recovery also works against real SlotInfo.value!
    n.set_tip(301_010);
    let r = recover_vault(&w.vault, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(r.ok);
    assert_eq!(r.status, "submitted");
    n.mine(20);
    let s3 = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s3.closed);
    assert_eq!(s3.balance_micronoid, 0);
}

#[test]
fn t02_real_gettx_finalizes_at_18_blocks_and_detects_reorg() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);

    let p = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p.ok);

    // Mine 6 blocks: tx mined at 300_006, tip=300_011 => 6/18 confirmations!
    n.mine(6);
    let s_mid = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s_mid.busy);
    assert_eq!(s_mid.pending_confirmations, Some(6));
    assert_eq!(s_mid.finality_target, NOID_FINALITY_DEPTH);
    assert_eq!(s_mid.reconciled_action.as_deref(), Some("awaiting_finality"));

    // Simulate reorg at inclusion height 300_006: canonical block hash changes!
    let orig_hash = n.0.lock().unwrap().block_hashes.get(&300_006).cloned().unwrap();
    n.set_block_hash(300_006, "ff".repeat(32));
    n.mine(15); // depth would be 21, but block hash is non-canonical!
    let s_reorg = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s_reorg.busy, "reorged non-canonical block must NEVER finalize!");
    assert_eq!(s_reorg.reconciled_action.as_deref(), Some("reorged_pending"));

    // Restore canonical hash -> now finalizes immediately!
    n.set_block_hash(300_006, orig_hash);
    let s_final = sync_vault(&w.vault, &n, None).unwrap();
    assert!(!s_final.busy);
    assert_eq!(s_final.pending_confirmations, None);
    assert_eq!(s_final.reconciled_action.as_deref(), Some("finalized_pay"));
}

#[test]
fn t03_and_t18_non_adjacent_slots_and_conflict_retry_loop() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    // Add an extra occupied slot so poisoned hints can trigger C-3 retry on attempts 0 & 1!
    n.put(20, &vendor(), 1);
    n.put(21, &vendor(), 1);
    n.0.lock().unwrap().poison_hints_remaining = 2;

    // Pay 1 succeeds even after 2 poisoned occupied hint attempts!
    let p1 = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p1.ok);
    n.mine(20);
    let s1 = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s1.reconciled_action.as_deref(), Some("finalized_pay"));

    // Payee NEVER moves its coin. Pay 2 MUST still succeed cleanly!
    let p2 = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p2.ok);
    n.mine(20);
    let s2 = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s2.reconciled_action.as_deref(), Some("finalized_pay"));

    // Payee STILL has not moved either coin. Cold recovery MUST still succeed cleanly!
    n.set_tip(301_010);
    let r = recover_vault(&w.vault, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(r.ok);
    n.mine(20);
    let s3 = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s3.closed);
    assert_eq!(s3.reconciled_action.as_deref(), Some("finalized_recover"));
}

#[test]
fn t04_offline_deadlock_resolved_for_pay_recover_and_bunker_plus_l13() {
    // 1. Pay -> offline 60 blocks (past 42-block pruning) -> sync advances cleanly!
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    n.mine(60);
    let s = sync_vault(&w.vault, &n, None).unwrap();
    assert!(!s.busy);
    assert_eq!(s.reconciled_action.as_deref(), Some("finalized_pay"));
    assert!(s.balance_micronoid > 0);

    // 2. Pay -> offline 60 blocks -> call recover_vault DIRECTLY without sync first!
    let w2 = setup();
    let n2 = RealV210Node::new(300_005);
    n2.put(10, &w2.root, 5_000_000_000);
    pay_from_vault(&pay_req(&w2, 1_000_000, false), &n2, Some((&w2.hot, &w2.pass))).unwrap();
    n2.mine(60);
    n2.set_tip(301_010);
    let r2 = recover_vault(&w2.vault, &n2, Some((&w2.cold, &w2.pass)), false).unwrap();
    assert!(r2.ok);

    // 3. Recover -> offline 60 blocks (pruned) -> sync closes vault cleanly!
    n2.mine(60);
    let s2 = sync_vault(&w2.vault, &n2, None).unwrap();
    assert!(!s2.busy);
    assert!(s2.closed);
    assert_eq!(s2.reconciled_action.as_deref(), Some("finalized_recover"));
    assert!(n2.owned(&w2.cold.address) > 4_900_000_000);

    // 4. Bunker unlock -> offline 60 blocks (pruned) -> status_bunker closes cleanly + L-13 tip regression guard!
    let bpath = w._dir.path().join("b1.bunker.json");
    let br = create_bunker(&CreateBunkerRequest {
        bunker_path: bpath.clone(),
        bunker_id: "b1".into(),
        label: "b1".into(),
        owner_address: w.cold.address.clone(),
        unlock_height: 301_000,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
        backup_out: None,
        backup_passphrase: None,
        kdf_params: KdfParams::fast_for_tests(),
    })
    .unwrap();
    let nb = RealV210Node::new(301_005);
    nb.put(10, &br.root_address, 1_000_000_000);
    let u = unlock_bunker(&bpath, &nb, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(u.ok);
    nb.mine(60); // pruned!
    let bst = status_bunker(&bpath, Some(&nb)).unwrap();
    assert!(bst.closed);
    assert!(bst.pending_txid.is_none());
    assert_eq!(bst.balance_micronoid, 0);

    // L-13: Tip regression on bunker must fail closed!
    nb.set_tip(300_000);
    assert!(status_bunker(&bpath, Some(&nb))
        .unwrap_err()
        .contains("regressed"));
}

#[test]
fn t05_and_t15_multi_deposit_guard_past_root_tracking_and_recovery() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 100_000_000);
    n.put(50, &w.root, 90_000_000);

    // Default pay MUST refuse when > 1 live UTXO exists at the current root!
    let refused = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass)));
    assert!(refused.is_err());
    assert!(refused.unwrap_err().contains("--allow-multi-utxo"));

    // Explicit --allow-multi-utxo allows spending largest UTXO, and past root is tracked!
    let paid = pay_from_vault(&pay_req(&w, 1_000_000, true), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(paid.ok);
    n.mine(20);
    let s = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s.reconciled_action.as_deref(), Some("finalized_pay"));
    assert_eq!(s.stranded_past_balance_micronoid, 90_000_000);
    assert_eq!(s.stranded_roots.len(), 1);
    assert_eq!(s.stranded_roots[0].root_address, w.root);

    // At recover_at, cold key can recover the stranded past root explicitly via --root-address!
    n.set_tip(301_010);
    let rec_past = recover_vault_with_options(
        &w.vault,
        &n,
        Some((&w.cold, &w.pass)),
        false,
        Some(&w.root),
        None,
    )
    .unwrap();
    assert!(rec_past.ok);
    assert_eq!(rec_past.recovered_root_address.as_deref(), Some(w.root.as_str()));
    n.mine(20);
    let s2 = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s2.stranded_past_balance_micronoid, 0);
    assert_eq!(n.owned(&w.root), 0);
    assert!(!s2.closed, "recovering past root must not close funded current root");

    // Now recover current root cleanly too!
    let rec_cur = recover_vault(&w.vault, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(rec_cur.ok);
    n.mine(20);
    let s3 = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s3.closed);
}

#[test]
fn t06_torn_log_allows_recovery_with_warning_and_repair_log_fixes_it() {
    let w = setup();
    let n = RealV210Node::new(301_010);
    n.put(10, &w.root, 5_000_000_000);

    // Corrupt successor log with torn write.
    let log_path = successor_log_path(&w.vault);
    std::fs::write(&log_path, b"{\"schema\":\"torn").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Cold recovery MUST SUCCEED with a warning instead of failing closed!
    let r = recover_vault(&w.vault, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(r.ok);
    assert!(!r.warnings.is_empty());

    // repair-log moves damaged bytes to .damaged and makes verify_successor_log_intact pass!
    let rep = repair_successor_log(&w.vault).unwrap();
    assert!(rep.ok && rep.repaired);
    assert_eq!(rep.kept_entries, 0);
    assert_eq!(rep.dropped_lines, 1);
    let dmg = PathBuf::from(rep.damaged_backup_path.unwrap());
    assert!(dmg.exists());
    assert!(verify_successor_log_intact(&w.vault).is_ok());

    // Now sync completes cleanly!
    n.mine(20);
    let s = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s.closed);
}

#[test]
fn t07_pending_in_mempool_never_cleared_past_18_blocks() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    n.hold(true);

    let p = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p.ok);

    // Mine 20 empty blocks while tx stays in node mempool -> MUST NOT clear pending_tx!
    n.mine(20);
    let s_held = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s_held.busy, "tx still in mempool MUST keep pending_tx!");
    assert_eq!(s_held.reconciled_action.as_deref(), Some("pending_in_mempool"));

    // Release mining -> tx mines + reaches finality -> vault advances with intact balance!
    n.hold(false);
    n.mine(20);
    let s_final = sync_vault(&w.vault, &n, None).unwrap();
    assert!(!s_final.busy);
    assert_eq!(s_final.reconciled_action.as_deref(), Some("finalized_pay"));
    assert!(s_final.balance_micronoid > 4_998_000_000);
}

#[test]
fn t08_subscription_payer_follows_multi_pull_and_late_pull_chain() {
    for late in [false, true] {
        let w = setup();
        let n = RealV210Node::new(300_005);
        let mk = |f: &str| {
            let p = w._dir.path().join(format!("{f}{late}.sub.json"));
            create_subscription(&CreateSubRequest {
                sub_path: p.clone(),
                sub_id: "s".into(),
                label: "s".into(),
                payer_address: w.cold.address.clone(),
                provider_address: w.hot.address.clone(),
                first_due_height: 300_025,
                period_blocks: 18,
                payment_micronoid: 5_000_000,
                recover_at: 300_500,
                max_fee_micronoid: FEE,
                allow_low_occupancy_fee: false,
            })
            .map(|r| (p, r.root_address))
            .unwrap()
        };
        let (payer, root) = mk("payer");
        let (prov, _) = mk("prov");
        n.put(10, &root, 50_000_000);
        status_subscription(&payer, Some(&n)).unwrap();

        if late {
            n.mine(100); // 80+ blocks late!
        } else {
            n.mine(20);
        }
        pull_subscription(&prov, &n, (&w.hot, &w.pass)).unwrap();
        n.mine(20);
        status_subscription(&prov, Some(&n)).unwrap();

        if !late {
            // Second pull WITHOUT moving payee's coin (also exercises C-3 for subscriptions!)
            pull_subscription(&prov, &n, (&w.hot, &w.pass)).unwrap();
            n.mine(20);
            status_subscription(&prov, Some(&n)).unwrap();
        }

        n.set_tip(300_600);
        let expected_claims = if late { 1 } else { 2 };
        let mut s = status_subscription(&payer, Some(&n)).unwrap();
        for _ in 0..10 {
            if s.claims_paid == expected_claims {
                break;
            }
            s = status_subscription(&payer, Some(&n)).unwrap();
        }
        assert!(s.balance_micronoid > 0, "late={late}: payer must find funded successor");
        assert!(s.can_cancel_now, "late={late}: payer must be able to cancel");
        assert_eq!(s.claims_paid, expected_claims);

        let c = cancel_subscription(&payer, &n, Some((&w.cold, &w.pass)), false).unwrap();
        assert!(c.ok);
        n.mine(20);
        let s_done = status_subscription(&payer, Some(&n)).unwrap();
        assert!(s_done.closed);
    }
}

#[test]
fn t09_audit_growth_capped_in_backup_never_blocks_pay() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);

    // Write 6,000 audit entries (~1.8 MiB) to audit.jsonl.
    let sample = json!({
        "schema": "no1d-host-audit-v1",
        "timestamp_unix": 1760000000u64,
        "vault_id": "a",
        "event": "wallet_pay",
        "outcome": "blocked_busy",
        "to": vendor(),
        "amount_micronoid": 1000000u64,
        "detail": "vault shard has an in-flight spend awaiting 18-block finality (padded test entry for M-6)"
    })
    .to_string()
        + "\n";
    let aud_path = audit_log_path(&w.vault);
    std::fs::write(&aud_path, sample.repeat(6000)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&aud_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Backup MUST succeed and verify cleanly despite huge audit log!
    pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap();
    verify_backup(&w.backup, &w.pass).unwrap();

    // And live payment with pre-broadcast backup MUST succeed!
    let p = pay_from_vault_with_backup(
        &pay_req(&w, 1_000_000, false),
        &n,
        Some((&w.hot, &w.pass)),
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(p.ok);
}

#[test]
fn t10_notsent_clears_pending_and_retry_succeeds() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    n.0.lock().unwrap().notsent = true;
    assert!(pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).is_err());

    n.0.lock().unwrap().notsent = false;
    let p = pay_from_vault(&pay_req(&w, 2_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p.ok);
    n.mine(20);
    let s = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s.reconciled_action.as_deref(), Some("finalized_pay"));
    assert!(verify_successor_log_intact(&w.vault).is_ok());
}

#[test]
fn t12_lock_free_freeze_marker_stops_inflight_pay_before_broadcast() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    let v_clone = w.vault.clone();

    let freezer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        run_cli(&[
            "policy".into(),
            "freeze".into(),
            "--vault".into(),
            v_clone.display().to_string(),
        ])
        .unwrap()
    });

    let pay_res = pay_from_vault_with_backup(
        &pay_req(&w, 1_000_000, false),
        &n,
        Some((&w.hot, &w.pass)),
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    );
    let freeze_val = freezer.join().unwrap();
    assert_eq!(freeze_val["policy"]["frozen"], true);

    // Payment MUST have aborted before broadcast, leaving mempool empty and pending_tx cleared!
    assert!(pay_res.is_err(), "in-flight pay must abort on freeze marker: {pay_res:?}");
    assert!(
        pay_res.unwrap_err().contains("frozen before"),
        "error should explain freeze abort"
    );
    assert_eq!(n.0.lock().unwrap().pool.len(), 0, "ZERO intents may be broadcast!");
    let st = AgentVaultState::load(&w.vault).unwrap();
    assert!(st.pending_tx.is_none(), "uncommitted pending_tx must be cleared");
}

#[test]
fn t13_escrow_requires_18_blocks_empty_and_reopens_if_coin_reappears() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    let p = w._dir.path().join("e.escrow.json");
    let r = create_escrow(&CreateEscrowRequest {
        escrow_path: p.clone(),
        escrow_id: "e".into(),
        memo: "".into(),
        payer_address: w.cold.address.clone(),
        payee_address: vendor(),
        expiry_height: 300_050,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    n.put(10, &r.root_address, 9_000_000);
    assert_eq!(status_escrow(&p, Some(&n)).unwrap().balance_micronoid, 9_000_000);

    // One transient empty read MUST NOT close escrow!
    n.0.lock().unwrap().hide = true;
    let s1 = status_escrow(&p, Some(&n)).unwrap();
    assert!(!s1.closed);
    assert_eq!(s1.status_label, "awaiting_empty_finality");

    // Even if hidden for 20 blocks so it closes, coin reappearance MUST reopen it!
    n.mine(20);
    let s2 = status_escrow(&p, Some(&n)).unwrap();
    assert!(s2.closed);

    n.0.lock().unwrap().hide = false;
    n.mine(50);
    let s3 = status_escrow(&p, Some(&n)).unwrap();
    assert!(!s3.closed, "escrow must reopen when coin is live on-chain");
    assert_eq!(s3.balance_micronoid, 9_000_000);
    assert!(s3.can_refund_now);

    let ref_res = settle_escrow(&p, &n, "refund", Some((&w.cold, &w.pass)), false).unwrap();
    assert!(ref_res.ok);
}

#[test]
fn t14_stale_backup_warns_and_adopts_funded_logged_successor() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    let old = w._dir.path().join("old.no1dbackup");
    pack_backup(&w.vault, &old, &w.pass, KdfParams::fast_for_tests()).unwrap();

    pay_from_vault_with_backup(
        &pay_req(&w, 1_000_000, false),
        &n,
        Some((&w.hot, &w.pass)),
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    n.mine(20);
    sync_vault(&w.vault, &n, None).unwrap();

    // 1. Restoring an old backup (before payment) surfaces clear stale_backup_warning!
    let d2 = tempfile::tempdir().unwrap();
    let v2 = d2.path().join("a.vault.json");
    restore_backup(&old, &v2, &w.pass, false).unwrap();
    let r2 = sync_vault(&v2, &n, None).unwrap();
    assert_eq!(r2.balance_micronoid, 0);
    assert!(
        r2.stale_backup_warning.is_some(),
        "stale backup must surface clear warning instead of silent 0"
    );

    // 2. If .successors.jsonl HAS the funded successor entry next to an older vault.json,
    //    sync_vault automatically adopts the verified funded successor!
    std::fs::copy(successor_log_path(&w.vault), successor_log_path(&v2)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(successor_log_path(&v2), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let r3 = sync_vault(&v2, &n, None).unwrap();
    assert!(r3.balance_micronoid > 4_998_000_000);
    assert_eq!(r3.reconciled_action.as_deref(), Some("adopted_logged_successor"));
    assert!(r3.recoverable_logged_root.is_some());
}

#[test]
fn t16_griefer_in_adjacent_slots_cannot_block_recovery_or_contracts() {
    let w = setup();
    let n = RealV210Node::new(301_010);
    n.put(10, &w.root, 5_000_000_000);
    // Griefer occupies BOTH s+1 and s+2!
    n.put(11, &vendor(), 1);
    n.put(12, &vendor(), 1);

    let r = recover_vault(&w.vault, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(r.ok);

    // Same for escrow with dust in s+1!
    let ep = w._dir.path().join("eg.escrow.json");
    let er = create_escrow(&CreateEscrowRequest {
        escrow_path: ep.clone(),
        escrow_id: "eg".into(),
        memo: "".into(),
        payer_address: w.cold.address.clone(),
        payee_address: vendor(),
        expiry_height: 301_000,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    n.put(30, &er.root_address, 10_000_000);
    n.put(31, &vendor(), 1);
    let esc_ref = settle_escrow(&ep, &n, "refund", Some((&w.cold, &w.pass)), false).unwrap();
    assert!(esc_ref.ok);
}

#[test]
fn t17_http_502_with_json_error_is_transport_and_proxy_error_preserves_pending() {
    // 1. Real HTTP 502 with JSON-RPC error body MUST return RpcError::Transport (uncertain)!
    let body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Upstream RPC unavailable"}}"#;
    let raw_resp = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let err = parse_http_json_rpc_response(raw_resp.as_bytes()).unwrap_err();
    assert!(
        matches!(err, RpcError::Transport(_)),
        "HTTP 502 with JSON error body MUST return RpcError::Transport, got {err:?}"
    );

    // 2. Even if an RPC wrapper returns RpcError::Remote("Upstream RPC unavailable") AFTER node
    //    admitted tx to mempool, pay MUST preserve pending_tx so zero coins are lost!
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    struct FlakyProxy(RealV210Node);
    impl NoidRpc for FlakyProxy {
        fn call(&self, m: &str, p: Value) -> Result<Value, RpcError> {
            let r = self.0.call(m, p);
            if m == "paranoid_submitTxIntent" {
                r?;
                return Err(RpcError::Remote {
                    code: -32000,
                    message: "Upstream RPC unavailable".into(),
                });
            }
            r
        }
    }
    let proxy = FlakyProxy(n.clone());
    assert!(pay_from_vault(&pay_req(&w, 1_000_000, false), &proxy, Some((&w.hot, &w.pass))).is_err());
    // Pending tx MUST be preserved!
    assert!(AgentVaultState::load(&w.vault).unwrap().pending_tx.is_some());
    n.mine(20);
    let s = sync_vault(&w.vault, &n, None).unwrap();
    assert!(!s.busy);
    assert_eq!(s.reconciled_action.as_deref(), Some("finalized_pay"));
    assert!(s.balance_micronoid > 4_998_000_000);
    assert_eq!(n.owned(&vendor()), 1_000_000);
}

#[test]
fn t19_backup_bundles_all_70_contracts_and_fails_loudly_past_cap() {
    let w = setup();
    let cdir = w._dir.path().join("contracts").join("a");
    std::fs::create_dir_all(&cdir).unwrap();
    for i in 0..70u64 {
        create_escrow(&CreateEscrowRequest {
            escrow_path: cdir.join(format!("esc-{i:03}.escrow.json")),
            escrow_id: format!("esc-{i:03}"),
            memo: "".into(),
            payer_address: w.cold.address.clone(),
            payee_address: vendor(),
            expiry_height: 300_050 + i,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        })
        .unwrap();
    }
    pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap();
    let ver = verify_backup(&w.backup, &w.pass).unwrap();
    let count = ver
        .bundled_files
        .iter()
        .filter(|x| x.starts_with("contracts/"))
        .count();
    assert_eq!(count, 70, "ALL 70 contracts must be bundled without omission");

    // Exceeding the 256 contract cap MUST fail loudly (never silently omit)!
    for i in 70..260u64 {
        create_escrow(&CreateEscrowRequest {
            escrow_path: cdir.join(format!("esc-{i:03}.escrow.json")),
            escrow_id: format!("esc-{i:03}"),
            memo: "".into(),
            payer_address: w.cold.address.clone(),
            payee_address: vendor(),
            expiry_height: 300_050 + i,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        })
        .unwrap();
    }
    let err = pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap_err();
    assert!(err.contains("refusing silent omission"));
}

#[test]
fn t20_pre_broadcast_backup_refresh_on_recover_escrow_and_subscription() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    let cdir = w._dir.path().join("contracts").join("a");
    std::fs::create_dir_all(&cdir).unwrap();
    let bcfg = (
        w.vault.as_path(),
        w.backup.as_path(),
        &w.pass,
        KdfParams::fast_for_tests(),
    );

    // 1. Escrow create + settle with backup refresh
    let ep = cdir.join("e1.escrow.json");
    let er = create_escrow_with_backup(
        &CreateEscrowRequest {
            escrow_path: ep.clone(),
            escrow_id: "e1".into(),
            memo: "test".into(),
            payer_address: w.cold.address.clone(),
            payee_address: vendor(),
            expiry_height: 300_050,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        },
        Some(bcfg),
    )
    .unwrap();
    assert!(er.backup_refreshed);
    assert!(er.last_backup_at.is_some());
    n.put(20, &er.root_address, 10_000_000);
    n.set_tip(300_060);
    let sr = settle_escrow_with_backup(&ep, &n, "refund", Some((&w.cold, &w.pass)), false, Some(bcfg))
        .unwrap();
    assert!(sr.ok && sr.backup_refreshed);

    // 2. Subscription create + pull + cancel with backup refresh
    let sp = cdir.join("s1.sub.json");
    let subr = create_subscription_with_backup(
        &CreateSubRequest {
            sub_path: sp.clone(),
            sub_id: "s1".into(),
            label: "s1".into(),
            payer_address: w.cold.address.clone(),
            provider_address: w.hot.address.clone(),
            first_due_height: 300_070,
            period_blocks: 18,
            payment_micronoid: 2_000_000,
            recover_at: 300_200,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        },
        Some(bcfg),
    )
    .unwrap();
    assert!(subr.backup_refreshed);
    n.put(30, &subr.root_address, 20_000_000);
    n.set_tip(300_075);
    let pr = pull_subscription_with_backup(&sp, &n, (&w.hot, &w.pass), Some(bcfg)).unwrap();
    assert!(pr.ok && pr.backup_refreshed);
    n.mine(20);
    status_subscription(&sp, Some(&n)).unwrap();
    n.set_tip(300_210);
    let cr = cancel_subscription_with_backup(&sp, &n, Some((&w.cold, &w.pass)), false, Some(bcfg))
        .unwrap();
    assert!(cr.ok && cr.backup_refreshed);

    // 3. Vault recover with pre-broadcast backup refresh
    n.put(40, &w.root, 50_000_000);
    n.set_tip(301_010);
    let rec = recover_vault_with_options(
        &w.vault,
        &n,
        Some((&w.cold, &w.pass)),
        false,
        None,
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(rec.ok && rec.backup_refreshed);
    assert!(verify_backup(&w.backup, &w.pass).is_ok());
}

#[test]
fn t21_h3_funding_uncertain_fields_pass_status_and_backup() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    let cdir = w._dir.path().join("contracts").join("a");
    std::fs::create_dir_all(&cdir).unwrap();

    // 1. Create escrow and write policy-daemon H-3 uncertain funding metadata directly into JSON.
    let ep = cdir.join("e-uncertain.escrow.json");
    create_escrow(&CreateEscrowRequest {
        escrow_path: ep.clone(),
        escrow_id: "e-uncertain".into(),
        memo: "h3-test".into(),
        payer_address: w.cold.address.clone(),
        payee_address: vendor(),
        expiry_height: 300_050,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    let mut esc_json: Value = serde_json::from_slice(&std::fs::read(&ep).unwrap()).unwrap();
    esc_json["funding_uncertain"] = json!(true);
    esc_json["funding_error"] = json!("rpc transport timeout after broadcast");
    esc_json["funding_attempted_at"] = json!("2026-12-21T07:00:00Z");
    std::fs::write(&ep, serde_json::to_vec_pretty(&esc_json).unwrap()).unwrap();

    // 2. Create subscription and write policy-daemon H-3 uncertain + reconciled metadata into JSON.
    let sp = cdir.join("s-uncertain.sub.json");
    create_subscription(&CreateSubRequest {
        sub_path: sp.clone(),
        sub_id: "s-uncertain".into(),
        label: "h3-sub".into(),
        payer_address: w.cold.address.clone(),
        provider_address: w.hot.address.clone(),
        first_due_height: 300_060,
        period_blocks: 18,
        payment_micronoid: 2_000_000,
        recover_at: 300_200,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    let mut sub_json: Value = serde_json::from_slice(&std::fs::read(&sp).unwrap()).unwrap();
    sub_json["funding_uncertain"] = json!(true);
    sub_json["funding_error"] = json!("upstream 502 during funding");
    sub_json["funding_attempted_at"] = json!("2026-12-21T07:00:00Z");
    sub_json["funding_reconciled_at"] = json!("2026-12-21T07:05:00Z");
    std::fs::write(&sp, serde_json::to_vec_pretty(&sub_json).unwrap()).unwrap();

    // Status checks MUST pass and preserve the H-3 fields!
    let es = status_escrow(&ep, Some(&n)).unwrap();
    assert!(es.ok);
    let esc_loaded = EscrowState::load(&ep).unwrap();
    assert_eq!(esc_loaded.funding_uncertain, Some(true));
    assert_eq!(
        esc_loaded.funding_error.as_deref(),
        Some("rpc transport timeout after broadcast")
    );
    assert_eq!(
        esc_loaded.funding_attempted_at.as_deref(),
        Some("2026-12-21T07:00:00Z")
    );

    let ss = status_subscription(&sp, Some(&n)).unwrap();
    assert!(ss.ok);
    let sub_loaded = SubscriptionState::load(&sp).unwrap();
    assert_eq!(sub_loaded.funding_uncertain, Some(true));
    assert_eq!(
        sub_loaded.funding_error.as_deref(),
        Some("upstream 502 during funding")
    );
    assert_eq!(
        sub_loaded.funding_reconciled_at.as_deref(),
        Some("2026-12-21T07:05:00Z")
    );

    // pack_backup + verify_backup MUST succeed with both contracts bundled!
    pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap();
    let ver = verify_backup(&w.backup, &w.pass).unwrap();
    assert!(ver
        .bundled_files
        .contains(&"contracts/e-uncertain.escrow.json".to_string()));
    assert!(ver
        .bundled_files
        .contains(&"contracts/s-uncertain.sub.json".to_string()));
}

#[test]
fn t22_c3_exact_v210_slot_conflict_triggers_retry() {
    assert!(is_slot_conflict_error("consensus: SlotConflict"));
    assert!(is_slot_conflict_error("OutputSlotNotEmpty"));
    assert!(is_slot_conflict_error("OutputSlotOccupied"));

    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    for s in 20..26u32 {
        n.put(s, &vendor(), 1);
    }
    // Poison hints for 3 attempts -> RealV210Node returns exact "consensus: SlotConflict" 3 times!
    n.0.lock().unwrap().poison_hints_remaining = 3;

    let p = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p.ok);
    assert_eq!(n.0.lock().unwrap().poison_hints_remaining, 0);
    assert_eq!(n.0.lock().unwrap().slot_conflict_rejections, 3);
}

#[test]
fn t23_h5_empty_subscription_scan_is_bounded_and_monotonic() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    let sp = w._dir.path().join("drained.sub.json");
    let subr = create_subscription(&CreateSubRequest {
        sub_path: sp.clone(),
        sub_id: "drained".into(),
        label: "drained".into(),
        payer_address: w.cold.address.clone(),
        provider_address: w.hot.address.clone(),
        first_due_height: 300_020,
        period_blocks: 18,
        payment_micronoid: 5_000_000,
        recover_at: 300_400,
        max_fee_micronoid: FEE,
        allow_low_occupancy_fee: false,
    })
    .unwrap();

    // Mark as previously funded, then remove the UTXO (simulating external cancel / drain).
    n.put(10, &subr.root_address, 50_000_000);
    let s0 = status_subscription(&sp, Some(&n)).unwrap();
    assert_eq!(s0.balance_micronoid, 50_000_000);
    n.0.lock().unwrap().slots.clear();
    n.set_tip(300_450);

    let mut prev_cursor: Option<u64> = None;
    let mut completed_iter = None;
    for iter in 0..120 {
        let before_calls = n.0.lock().unwrap().get_object_instances_calls;
        let rep = status_subscription(&sp, Some(&n)).unwrap();
        let after_calls = n.0.lock().unwrap().get_object_instances_calls;
        let delta = after_calls - before_calls;
        // 1 call for current opening + at most 60 bounded scan probes!
        assert!(
            delta <= 61,
            "iter {iter}: expected <= 61 probes, got {delta}"
        );
        let st = SubscriptionState::load(&sp).unwrap();
        if let Some(cur) = st.last_scanned_height {
            if let Some(prev) = prev_cursor {
                assert!(
                    cur >= prev,
                    "last_scanned_height rewound from {prev} to {cur}!"
                );
            }
            prev_cursor = Some(cur);
        }
        if rep.balance_micronoid == 0 {
            assert_eq!(st.last_scanned_height, Some(300_399));
            completed_iter = Some(iter);
            break;
        }
    }
    assert!(
        completed_iter.is_some(),
        "empty subscription scan must terminate monotonically without infinite wrap-around"
    );

    // Subsequent status call after completion MUST do 0 successor scan probes (only 1 current check)!
    let before = n.0.lock().unwrap().get_object_instances_calls;
    let rep_after = status_subscription(&sp, Some(&n)).unwrap();
    let after = n.0.lock().unwrap().get_object_instances_calls;
    assert_eq!(rep_after.balance_micronoid, 0);
    assert_eq!(after - before, 1, "completed scan must not re-scan");
}

#[test]
fn t24_c2_h1_inclusion_height_finality_guard_and_dual_rpc_asymmetry() {
    // 1. Vault sync MUST refuse state-based H-1 finalization before `inclusion_height + 17`
    //    even if `tip >= created_height + 18` and `getTx` returns Null!
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);
    n.hold(true);

    let p = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p.ok);
    let txid = p.txid.clone().unwrap();

    // Hold in mempool for 20 blocks (created_height = 300_006), then mine at 300_026!
    n.mine(20);
    n.hold(false);
    n.mine(1); // mined at height 300_026 (1 confirmation!)

    // First sync sees inclusion_height = 300_026 (1/18 confs) and persists it.
    let s1 = sync_vault(&w.vault, &n, None).unwrap();
    assert!(s1.busy);
    assert_eq!(s1.pending_confirmations, Some(1));

    // Now simulate `getTx` returning Null while tip = 300_030 (< 300_026 + 17 = 300_043).
    // Even though tip (300_030) >= created_height + 18 (300_024) AND successor is live,
    // sync MUST NOT finalize prematurely!
    n.mine(4); // tip = 300_030 (only 5 confs)
    n.0.lock().unwrap().hide_get_tx = true;
    let s_early = sync_vault(&w.vault, &n, None).unwrap();
    assert!(
        s_early.busy,
        "MUST refuse H-1 state-based finalization before inclusion_height + 17!"
    );

    // Advance to tip = 300_043 (inclusion_height + 17 = 18 confirmations) -> now allowed!
    n.mine(13); // tip = 300_043
    let s_final = sync_vault(&w.vault, &n, None).unwrap();
    assert!(!s_final.busy);
    assert_eq!(s_final.reconciled_action.as_deref(), Some("finalized_pay"));

    // 2. DualRemote `dual_rpc_get_tx` on asymmetric (Some(ia), None):
    //    - When tip < inc + NOID_FINALITY_DEPTH -> returns dual_pending (unconfirmed, NOT Null!)
    //    - When tip >= inc + NOID_FINALITY_DEPTH -> returns Null (genuinely pruned on one node)
    let na = RealV210Node::new(300_026);
    let nb = RealV210Node::new(300_025);
    na.0.lock()
        .unwrap()
        .txs
        .insert(txid.clone(), (300_026, format!("{:064x}", 300_026), 1));
    let recent_val = dual_rpc_get_tx(&na, "node-a", &nb, "node-b", &txid).unwrap();
    assert_eq!(recent_val["dual_pending"], json!(true));
    assert_eq!(recent_val["confirmed"], json!(false));

    // Verify `rpc_get_tx` treats a dual_pending payload as unconfirmed (not None, not confirmed).
    struct ConstRpc(Value);
    impl NoidRpc for ConstRpc {
        fn call(&self, _m: &str, _p: Value) -> Result<Value, RpcError> {
            Ok(self.0.clone())
        }
    }
    let parsed = rpc_get_tx(&ConstRpc(recent_val), &txid).unwrap().unwrap();
    assert!(!parsed.confirmed);
    assert_eq!(parsed.confirmations, 0);

    // Advance both nodes past inc + NOID_FINALITY_DEPTH (300_026 + 18 = 300_044) while tx still
    // visible on node A (< 42 blocks old) and pruned on node B -> now Null is permitted!
    na.set_tip(300_045);
    nb.set_tip(300_045);
    let old_val = dual_rpc_get_tx(&na, "node-a", &nb, "node-b", &txid).unwrap();
    assert_eq!(old_val, Value::Null);

    // 3. `rpc_object_instances` skips amount == 0 slots, and `dual_rpc_object_instances` ignores order!
    let zero_and_valid = ConstRpc(json!({
        "slots": [
            {"slot_index": 50, "value": 0, "creation_id": 1, "owner": w.root, "empty": false},
            {"slot_index": 51, "value": 1000, "creation_id": 2, "owner": w.root, "empty": false}
        ]
    }));
    let filtered = rpc_object_instances(&zero_and_valid, "00").unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].slot_index, 51);

    let order_a = ConstRpc(json!({
        "slots": [
            {"slot_index": 20, "value": 200, "creation_id": 2, "owner": w.root, "empty": false},
            {"slot_index": 10, "value": 100, "creation_id": 1, "owner": w.root, "empty": false}
        ]
    }));
    let order_b = ConstRpc(json!({
        "slots": [
            {"slot_index": 10, "value": 100, "creation_id": 1, "owner": w.root, "empty": false},
            {"slot_index": 20, "value": 200, "creation_id": 2, "owner": w.root, "empty": false}
        ]
    }));
    assert!(dual_rpc_object_instances(&order_a, "a", &order_b, "b", "00").is_ok());
}

#[test]
fn t25_large_history_and_257_closed_contracts_never_block_pay_or_cold_recovery() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);

    // (a) Populate 260 history receipts + large successor log (> 600 KiB) + large audit log!
    let mut st = AgentVaultState::load(&w.vault).unwrap();
    let cur_op = st.current_opening().unwrap();
    let op_sha = sha256_hex(&opening_bytes(&cur_op).unwrap());
    for seq in 1..=260u64 {
        st.push_receipt(VaultReceipt {
            seq,
            kind: VaultTxKind::Pay,
            txid: format!("{:064x}", seq),
            to: vendor(),
            amount_micronoid: 100_000,
            fee_micronoid: 12_500,
            memo: format!("recurring-agent-payment-receipt-number-{seq:04}-padding-memo"),
            height: 300_000 + seq,
            inclusion_height: 300_000 + seq,
            block_hash: format!("{:064x}", 1000 + seq),
            prev_root_address: w.root.clone(),
            next_root_address: Some(w.root.clone()),
            opening_sha256: op_sha.clone(),
            finalized_at_unix: 1_760_000_000 + seq,
        });
    }
    st.next_receipt_seq = 261;
    st.save(&w.vault).unwrap();

    // Append 400 valid 699-byte successor entries (~720 KiB, well past 256 KiB tail cap).
    let succ_path = successor_log_path(&w.vault);
    let mut succ_buf = Vec::new();
    for seq in 1..=400u64 {
        let entry = SuccessorLogEntry {
            schema: SUCCESSOR_LOG_SCHEMA.to_string(),
            vault_id: st.vault_id.clone(),
            seq,
            txid: format!("{:064x}", 10_000 + seq),
            prev_root_address: w.root.clone(),
            next_root_address: w.root.clone(),
            next_opening_hex: st.current_opening_hex.clone(),
            opening_sha256: op_sha.clone(),
            created_height: 300_000 + seq,
            created_at_unix: 1_760_000_000 + seq,
        };
        succ_buf.extend_from_slice(serde_json::to_string(&entry).unwrap().as_bytes());
        succ_buf.push(b'\n');
    }
    std::fs::write(&succ_path, &succ_buf).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&succ_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(succ_buf.len() > 600 * 1024);

    // Pack backup -> MUST succeed well under 2 MiB, keep on-disk vault.json untrimmed (260),
    // and trim backup copy history to MAX_BACKUP_VAULT_HISTORY (32)!
    let sum = pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap();
    assert!(sum.ok);
    let backup_size = std::fs::metadata(&w.backup).unwrap().len() as usize;
    assert!(
        backup_size < MAX_BACKUP_PLAIN_BYTES,
        "backup file should stay comfortably bounded, got {backup_size} bytes"
    );
    assert_eq!(
        AgentVaultState::load(&w.vault).unwrap().history.len(),
        260,
        "on-disk vault.json history MUST NOT be trimmed by pack_backup"
    );
    let d_restore = tempfile::tempdir().unwrap();
    let v_restore = d_restore.path().join("a.vault.json");
    restore_backup(&w.backup, &v_restore, &w.pass, false).unwrap();
    let restored_st = AgentVaultState::load(&v_restore).unwrap();
    assert_eq!(restored_st.history.len(), MAX_BACKUP_VAULT_HISTORY);
    assert_eq!(restored_st.history.last().unwrap().seq, 260);
    assert_eq!(restored_st.current_opening_hex, st.current_opening_hex);
    assert_eq!(restored_st.initial_opening_hex, st.initial_opening_hex);

    // (b) 257 closed contracts + 2 active contracts MUST NOT count closed contracts toward 256 cap!
    let cdir = w._dir.path().join("contracts").join("a");
    std::fs::create_dir_all(&cdir).unwrap();
    for i in 0..259u64 {
        let ep = cdir.join(format!("hist-{i:03}.escrow.json"));
        create_escrow(&CreateEscrowRequest {
            escrow_path: ep.clone(),
            escrow_id: format!("hist-{i:03}"),
            memo: "".into(),
            payer_address: w.cold.address.clone(),
            payee_address: vendor(),
            expiry_height: 300_050 + i,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        })
        .unwrap();
        if i < 257 {
            let mut est = EscrowState::load(&ep).unwrap();
            est.closed = true;
            est.save(&ep, false).unwrap();
        }
    }
    let bsum = pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap();
    let bundled_contracts: Vec<&String> = bsum
        .bundled_files
        .iter()
        .filter(|f| f.starts_with("contracts/"))
        .collect();
    assert_eq!(
        bundled_contracts.len(),
        2,
        "only the 2 active (!closed) contracts should be bundled"
    );

    // Live payment with pre-broadcast backup MUST succeed!
    let paid = pay_from_vault_with_backup(
        &pay_req(&w, 1_000_000, false),
        &n,
        Some((&w.hot, &w.pass)),
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(paid.ok && paid.backup_refreshed);
    n.mine(20);
    sync_vault(&w.vault, &n, None).unwrap();

    // (c1) Corrupt contract file causes pack_backup to fail, YET cold recovery STILL SUCCEEDS!
    let bad_contract = cdir.join("corrupt-001.escrow.json");
    std::fs::write(&bad_contract, b"{not valid json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_contract, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).is_err());

    n.set_tip(301_010);
    let rec1 = recover_vault_with_options(
        &w.vault,
        &n,
        Some((&w.cold, &w.pass)),
        false,
        None,
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(rec1.ok, "cold recovery must succeed even with corrupt contract file");
    assert!(!rec1.backup_refreshed);
    assert!(
        rec1.warnings
            .iter()
            .any(|msg| msg.contains("pre-broadcast .no1dbackup refresh skipped during cold recovery")),
        "expected skipped-backup warning, got {:?}",
        rec1.warnings
    );

    // (c2) 260 active contracts causes pack_backup to fail, YET cold recovery STILL SUCCEEDS!
    let w2 = setup();
    let n2 = RealV210Node::new(301_010);
    n2.put(10, &w2.root, 5_000_000_000);
    let cdir2 = w2._dir.path().join("contracts").join("a");
    std::fs::create_dir_all(&cdir2).unwrap();
    for i in 0..260u64 {
        create_escrow(&CreateEscrowRequest {
            escrow_path: cdir2.join(format!("act-{i:03}.escrow.json")),
            escrow_id: format!("act-{i:03}"),
            memo: "".into(),
            payer_address: w2.cold.address.clone(),
            payee_address: vendor(),
            expiry_height: 300_050 + i,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        })
        .unwrap();
    }
    assert!(pack_backup(&w2.vault, &w2.backup, &w2.pass, KdfParams::fast_for_tests()).is_err());
    let rec2 = recover_vault_with_options(
        &w2.vault,
        &n2,
        Some((&w2.cold, &w2.pass)),
        false,
        None,
        Some((&w2.backup, &w2.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(rec2.ok, "cold recovery must succeed even with >256 active contracts");
    assert!(!rec2.backup_refreshed);
    assert!(rec2
        .warnings
        .iter()
        .any(|msg| msg.contains("pre-broadcast .no1dbackup refresh skipped during cold recovery")));
}

#[test]
fn t26_h5_subscription_scan_saves_progress_across_429_rate_limits() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    let mk = |name: &str| {
        let p = w._dir.path().join(format!("{name}.sub.json"));
        create_subscription(&CreateSubRequest {
            sub_path: p.clone(),
            sub_id: "late400".into(),
            label: "late400".into(),
            payer_address: w.cold.address.clone(),
            provider_address: w.hot.address.clone(),
            first_due_height: 300_025,
            period_blocks: 18,
            payment_micronoid: 5_000_000,
            recover_at: 300_600,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        })
        .map(|r| (p, r.root_address))
        .unwrap()
    };
    let (payer, root) = mk("payer");
    let (prov, _) = mk("prov");
    n.put(10, &root, 50_000_000);
    status_subscription(&payer, Some(&n)).unwrap();

    // Provider pulls 400 blocks late (first_due = 300_025, pull at 300_426 -> 401 blocks late!).
    n.set_tip(300_425);
    pull_subscription(&prov, &n, (&w.hot, &w.pass)).unwrap();
    n.mine(20);
    status_subscription(&prov, Some(&n)).unwrap();
    n.set_tip(300_650);

    // Wrap node in a 429 rate-limiter that returns HTTP 429 after every 50 calls.
    struct RateLimitedNode {
        inner: RealV210Node,
        calls_since_limit: Arc<Mutex<usize>>,
        rate_limit_hits: Arc<Mutex<usize>>,
        limit_every: usize,
    }
    impl NoidRpc for RateLimitedNode {
        fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
            let mut count = self.calls_since_limit.lock().unwrap();
            *count += 1;
            if *count >= self.limit_every {
                *count = 0;
                *self.rate_limit_hits.lock().unwrap() += 1;
                return Err(RpcError::Transport("HTTP status 429".into()));
            }
            drop(count);
            self.inner.call(method, params)
        }
    }

    let rl = RateLimitedNode {
        inner: n.clone(),
        calls_since_limit: Arc::new(Mutex::new(0)),
        rate_limit_hits: Arc::new(Mutex::new(0)),
        limit_every: 50,
    };

    let mut prev_cursor: Option<u64> = None;
    let mut found_report = None;
    for _ in 0..250 {
        match status_subscription(&payer, Some(&rl)) {
            Ok(rep) => {
                let st = SubscriptionState::load(&payer).unwrap();
                if rep.claims_paid == 1 && rep.balance_micronoid > 0 {
                    found_report = Some(rep);
                    break;
                }
                if let Some(cur) = st.last_scanned_height {
                    if let Some(prev) = prev_cursor {
                        assert!(
                            cur >= prev,
                            "scan cursor rewound after Ok: {prev} -> {cur}"
                        );
                    }
                    prev_cursor = Some(cur);
                }
            }
            Err(e) => {
                assert!(e.contains("HTTP status 429"), "unexpected error: {e}");
                let st = SubscriptionState::load(&payer).unwrap();
                if let Some(cur) = st.last_scanned_height {
                    if let Some(prev) = prev_cursor {
                        assert!(
                            cur >= prev,
                            "scan cursor rewound on 429: {prev} -> {cur}"
                        );
                    }
                    prev_cursor = Some(cur);
                }
            }
        }
    }

    let hits = *rl.rate_limit_hits.lock().unwrap();
    assert!(
        hits > 10,
        "expected many 429 rate-limit interruptions during 400-block scan, got {hits}"
    );
    let rep = found_report.expect("must discover 400-block-late funded successor across 429s");
    assert_eq!(rep.claims_paid, 1);
    assert!(rep.balance_micronoid > 0);
    assert!(rep.can_cancel_now);

    // Cancel succeeds and closes subscription!
    let c = cancel_subscription(&payer, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(c.ok);
    n.mine(20);
    let done = status_subscription(&payer, Some(&n)).unwrap();
    assert!(done.closed);
}

#[test]
fn t27_past_roots_sync_bounded_rpc_budget() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    n.put(10, &w.root, 5_000_000_000);

    // Populate 35 distinct, valid past_roots in vault.json.
    let mut st = AgentVaultState::load(&w.vault).unwrap();
    let base_op = st.current_opening().unwrap();
    let mut funded_root_addr = String::new();
    for i in 0..35usize {
        let mut op = base_op.clone();
        let rem_budget = st.params.budget_micronoid.saturating_sub(((i + 1) as u64) * 100_000);
        let next_reset = st.params.start_height + st.params.period_blocks + (i as u64);
        op.state = pack_state([rem_budget, next_reset]);
        let ra = op.root().to_bech32();
        if i == 20 {
            funded_root_addr = ra.clone();
        }
        st.past_roots
            .push(PastRootRecord::from_opening(&op, 300_000 + i as u64, 0));
    }
    st.save(&w.vault).unwrap();

    // Deposit 7.5 NOID onto past_roots[20] on-chain!
    n.put(500, &funded_root_addr, 7_500_000);

    let mut discovered_at = None;
    for sync_idx in 0..15 {
        let before = n.0.lock().unwrap().get_object_instances_calls;
        let rep = sync_vault(&w.vault, &n, None).unwrap();
        let after = n.0.lock().unwrap().get_object_instances_calls;
        let delta = after - before;
        assert!(
            delta <= 5,
            "sync #{sync_idx}: expected <= 5 getObjectInstances calls, got {delta}"
        );
        if rep.stranded_past_balance_micronoid == 7_500_000 {
            assert_eq!(rep.stranded_roots.len(), 1);
            assert_eq!(rep.stranded_roots[0].root_address, funded_root_addr);
            discovered_at = Some(sync_idx);
            break;
        }
    }
    assert!(
        discovered_at.is_some(),
        "round-robin bounded sync must discover funded past root at index 20"
    );

    // Subsequent syncs keep reporting stranded_past_balance_micronoid AND stay <= 5 calls!
    for extra in 0..3 {
        let before = n.0.lock().unwrap().get_object_instances_calls;
        let rep = sync_vault(&w.vault, &n, None).unwrap();
        let after = n.0.lock().unwrap().get_object_instances_calls;
        assert!(after - before <= 5, "extra sync #{extra} exceeded RPC budget");
        assert_eq!(rep.stranded_past_balance_micronoid, 7_500_000);
        assert_eq!(rep.stranded_roots.len(), 1);
    }
}

#[test]
fn t28_dust_utxo_cannot_dos_agent_while_real_second_deposit_obeys_policy() {
    let w = setup();
    let n = RealV210Node::new(300_005);

    // Fund vault root with 100 NOID PLUS 1 μNOID and 50,000 μNOID dust DoS UTXOs!
    n.put(10, &w.root, 100_000_000);
    n.put(11, &w.root, 1);
    n.put(12, &w.root, 50_000);

    // Default pay (allow_multi_utxo = false) MUST SUCCEED — dust cannot DoS the agent!
    let p1 = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p1.ok);
    n.mine(20);
    let s1 = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s1.reconciled_action.as_deref(), Some("finalized_pay"));

    // Now send a real 90 NOID second deposit to the new current root!
    n.put(60, &s1.current_root_address, 90_000_000);

    // With default policy (allow_multi_utxo = false) and req.allow_multi_utxo = false -> MUST BLOCK!
    let blocked = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass)));
    assert!(blocked.is_err());
    assert!(blocked.unwrap_err().contains("--allow-multi-utxo"));

    // Enable policy.allow_multi_utxo via CLI `policy set --allow-multi-utxo true`!
    let pol_res = run_cli(&[
        "policy".into(),
        "set".into(),
        "--vault".into(),
        w.vault.display().to_string(),
        "--allow-multi-utxo".into(),
        "true".into(),
    ])
    .unwrap();
    assert_eq!(pol_res["policy"]["allow_multi_utxo"], json!(true));
    assert!(HostPolicy::load_or_default(&w.vault).unwrap().allow_multi_utxo);

    // Now pay_from_vault with req.allow_multi_utxo = false SUCCEEDS because policy allows it!
    let p2 = pay_from_vault(&pay_req(&w, 1_000_000, false), &n, Some((&w.hot, &w.pass))).unwrap();
    assert!(p2.ok);
    n.mine(20);
    let s2 = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(s2.reconciled_action.as_deref(), Some("finalized_pay"));
    assert_eq!(s2.stranded_past_balance_micronoid, 90_000_000 + 50_001);
    assert!(s2
        .stranded_roots
        .iter()
        .any(|r| r.root_address == s1.current_root_address && r.balance_micronoid == 90_000_000));
}

#[test]
fn t29_compact_past_roots_survives_3000_payments_under_vault_and_backup_caps() {
    let w = setup();
    let mut st = AgentVaultState::load(&w.vault).unwrap();
    let base_op = st.current_opening().unwrap();

    // Populate 3,000 distinct compact past_roots and retain sample original 699-byte openings.
    let mut samples: Vec<(usize, [u8; 699])> = Vec::new();
    for i in 0..3_000usize {
        let mut op = base_op.clone();
        let rem_budget = st
            .params
            .budget_micronoid
            .saturating_sub((i as u64 + 1) * 1_000);
        let next_reset = st.params.start_height + st.params.period_blocks + ((i % 200) as u64);
        op.state = pack_state([rem_budget, next_reset]);
        if i == 0 || i == 1_500 || i == 2_999 {
            samples.push((i, opening_bytes(&op).unwrap()));
        }
        st.past_roots
            .push(PastRootRecord::from_opening(&op, 300_000 + i as u64, 0));
    }

    st.save(&w.vault).unwrap();
    let vault_bytes = std::fs::metadata(&w.vault).unwrap().len() as usize;
    assert!(
        vault_bytes < MAX_VAULT_STATE_FILE_BYTES / 2,
        "3,000 compact past_roots vault.json ({vault_bytes} B) should stay well under 4 MiB cap"
    );

    // Populate a full >1 MiB audit.jsonl AND >1 MiB valid vault.successors.jsonl alongside the
    // 3,000 compact past_roots (exact aged-vault stress scenario), then pack AND run a live payment!
    let aud_sample = json!({
        "schema": "no1d-host-audit-v1",
        "timestamp_unix": 1760000000u64,
        "vault_id": "a",
        "event": "wallet_pay",
        "outcome": "allowed",
        "to": vendor(),
        "amount_micronoid": 1000000u64,
        "detail": "aged vault audit line padding for 3,000-payment backup cap verification"
    })
    .to_string()
        + "\n";
    let aud_path = audit_log_path(&w.vault);
    std::fs::write(&aud_path, aud_sample.repeat(4000)).unwrap();
    let succ_entry = json!({
        "schema": "no1d-agent-vault-successor-log-v1",
        "vault_id": "a",
        "seq": 1u64,
        "txid": "aa".repeat(32),
        "prev_root_address": st.initial_root_address,
        "next_root_address": st.current_root_address,
        "next_opening_hex": st.current_opening_hex,
        "opening_sha256": noid_vault_cli::secret::sha256_hex(&opening_bytes(&st.current_opening().unwrap()).unwrap()),
        "created_height": 300_005u64,
        "created_at_unix": 1760000000u64
    })
    .to_string()
        + "\n";
    let succ_path = successor_log_path(&w.vault);
    std::fs::write(&succ_path, succ_entry.repeat(700)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&aud_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&succ_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let loaded = AgentVaultState::load(&w.vault).unwrap();
    assert_eq!(loaded.past_roots.len(), 3_000);
    assert!(loaded
        .past_roots
        .iter()
        .all(|r| r.state_hex.is_some() && r.opening_hex.is_none()));

    // Pack, verify, and restore encrypted .no1dbackup; ensure plaintext is well below 2 MiB cap!
    let bsum = pack_backup(&w.vault, &w.backup, &w.pass, KdfParams::fast_for_tests()).unwrap();
    assert!(bsum.ok);
    let (_outer, plain) = open_and_validate_backup(&w.backup, &w.pass).unwrap();
    let plain_len = serde_json::to_vec(&plain).unwrap().len();
    assert!(
        plain_len < MAX_BACKUP_PLAIN_BYTES,
        "backup plaintext ({plain_len} B) must stay below 2 MiB cap"
    );

    // Live payment with mandatory pre-broadcast backup refresh MUST succeed on the 3,000-root aged vault!
    let n_aged = RealV210Node::new(300_005);
    n_aged.put(10, &w.root, 5_000_000_000);
    let live_pay = pay_from_vault_with_backup(
        &pay_req(&w, 1_000_000, false),
        &n_aged,
        Some((&w.hot, &w.pass)),
        Some((&w.backup, &w.pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(live_pay.ok && live_pay.backup_refreshed);
    let ver = verify_backup(&w.backup, &w.pass).unwrap();
    assert!(ver.ok && ver.seq >= 2);

    let restored_path = w._dir.path().join("restored_3000").join("vault.json");
    restore_backup(&w.backup, &restored_path, &w.pass, false).unwrap();
    let restored = AgentVaultState::load(&restored_path).unwrap();
    assert_eq!(restored.past_roots.len(), 3_000);

    // Verify bit-for-bit 699-byte ObjectOpening reconstruction across samples.
    for (idx, expected_bytes) in &samples {
        let reconstructed = restored
            .past_root_opening(&restored.past_roots[*idx])
            .unwrap();
        assert_eq!(
            opening_bytes(&reconstructed).unwrap(),
            *expected_bytes,
            "reconstructed 699-byte opening mismatch at past_roots[{idx}]"
        );
    }

    // Also verify backward-compatible loading of a legacy full opening_hex record AND automatic
    // compaction into 32-char state_hex inside pack_backup!
    let w_legacy = setup();
    let mut leg_st = AgentVaultState::load(&w_legacy.vault).unwrap();
    let mut leg_op = leg_st.current_opening().unwrap();
    leg_op.state = pack_state([
        leg_st.params.budget_micronoid - 500_000,
        leg_st.params.start_height + leg_st.params.period_blocks + 7,
    ]);
    let leg_bytes = opening_bytes(&leg_op).unwrap();
    leg_st.past_roots.push(PastRootRecord {
        state_hex: None,
        opening_hex: Some(opening_to_hex(&leg_op).unwrap()),
        root_address: leg_op.root().to_bech32(),
        retired_at_height: 300_010,
        last_balance_micronoid: 0,
    });
    leg_st.save(&w_legacy.vault).unwrap();
    let leg_loaded = AgentVaultState::load(&w_legacy.vault).unwrap();
    assert_eq!(
        opening_bytes(&leg_loaded.past_root_opening(&leg_loaded.past_roots[0]).unwrap()).unwrap(),
        leg_bytes
    );

    pack_backup(
        &w_legacy.vault,
        &w_legacy.backup,
        &w_legacy.pass,
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let leg_restored_path = w_legacy._dir.path().join("leg_restored").join("vault.json");
    restore_backup(&w_legacy.backup, &leg_restored_path, &w_legacy.pass, false).unwrap();
    let leg_restored = AgentVaultState::load(&leg_restored_path).unwrap();
    assert!(leg_restored.past_roots[0].state_hex.is_some());
    assert!(leg_restored.past_roots[0].opening_hex.is_none());
    assert_eq!(
        opening_bytes(
            &leg_restored
                .past_root_opening(&leg_restored.past_roots[0])
                .unwrap()
        )
        .unwrap(),
        leg_bytes
    );
}

#[test]
fn t30_dust_past_roots_never_hide_real_deposit_or_break_default_recovery() {
    let w = setup();
    let n = RealV210Node::new(300_005);

    // Build 4 retired past_roots:
    // - indices 0, 1, 2: dusted with 1 μNOID each (and already recorded as last_balance_micronoid=1)
    // - index 3: holds a real 2,000 NOID deposit (initially undiscovered: last_balance_micronoid=0)
    let mut st = AgentVaultState::load(&w.vault).unwrap();
    let base_op = st.current_opening().unwrap();
    let mut roots = Vec::new();
    for i in 0..4usize {
        let mut op = base_op.clone();
        let rem_budget = st
            .params
            .budget_micronoid
            .saturating_sub(((i + 1) as u64) * 100_000);
        let next_reset = st.params.start_height + st.params.period_blocks + (i as u64);
        op.state = pack_state([rem_budget, next_reset]);
        let ra = op.root().to_bech32();
        let initial_bal = if i < 3 { 1 } else { 0 };
        st.past_roots
            .push(PastRootRecord::from_opening(&op, 300_000 + i as u64, initial_bal));
        roots.push(ra);
    }
    st.save(&w.vault).unwrap();

    // Put 1 μNOID dust on past_roots[0..3] and 2,000 NOID on past_roots[3].
    n.put(500, &roots[0], 1);
    n.put(501, &roots[1], 1);
    n.put(502, &roots[2], 1);
    n.put(503, &roots[3], 2_000_000_000);

    // Sync MUST NOT be starved by the 3 dust past roots and must discover the 2,000 NOID root!
    let mut discovered = false;
    for sync_idx in 0..5 {
        let before = n.0.lock().unwrap().get_object_instances_calls;
        let rep = sync_vault(&w.vault, &n, None).unwrap();
        let after = n.0.lock().unwrap().get_object_instances_calls;
        assert!(
            after - before <= 5,
            "sync #{sync_idx}: exceeded bounded RPC budget"
        );
        if rep
            .stranded_roots
            .iter()
            .any(|r| r.root_address == roots[3] && r.balance_micronoid == 2_000_000_000)
        {
            discovered = true;
            break;
        }
    }
    assert!(
        discovered,
        "dust past roots must NEVER starve round-robin discovery of the 2,000 NOID past root"
    );

    // Advance tip past recover_at (301_000) with current root empty, and run DEFAULT cold recovery
    // (no --root-address). Must skip all 3 dust past roots and sweep the 2,000 NOID root cleanly!
    n.set_tip(301_050);
    let rec = recover_vault(&w.vault, &n, Some((&w.cold, &w.pass)), false).unwrap();
    assert!(rec.ok, "default cold recovery must succeed");
    assert_eq!(rec.recovered_root_address.as_deref(), Some(roots[3].as_str()));
    assert_eq!(rec.balance_micronoid, 2_000_000_000);
    assert!(rec.sweep_payout_micronoid > 1_999_000_000);

    n.mine(20);
    let final_sync = sync_vault(&w.vault, &n, None).unwrap();
    assert_eq!(
        final_sync.reconciled_action.as_deref(),
        Some("finalized_past_root_recover")
    );
    assert!(
        !final_sync
            .stranded_roots
            .iter()
            .any(|r| r.root_address == roots[3] && r.balance_micronoid > 0),
        "swept 2,000 NOID past root should now have 0 balance"
    );
}

#[test]
fn t31_cancel_subscription_reports_scan_in_progress_when_bounded_scan_incomplete() {
    let w = setup();
    let n = RealV210Node::new(300_005);
    let mk = |name: &str| {
        let p = w._dir.path().join(format!("{name}.sub.json"));
        create_subscription(&CreateSubRequest {
            sub_path: p.clone(),
            sub_id: "latecancel".into(),
            label: "latecancel".into(),
            payer_address: w.cold.address.clone(),
            provider_address: w.hot.address.clone(),
            first_due_height: 300_025,
            period_blocks: 18,
            payment_micronoid: 5_000_000,
            recover_at: 300_600,
            max_fee_micronoid: FEE,
            allow_low_occupancy_fee: false,
        })
        .map(|r| (p, r.root_address))
        .unwrap()
    };
    let (payer, root) = mk("payer");
    let (prov, _) = mk("prov");
    n.put(10, &root, 50_000_000);
    status_subscription(&payer, Some(&n)).unwrap();

    // Provider pulls 400 blocks late so 1 bounded scan chunk cannot reach the successor yet.
    n.set_tip(300_425);
    pull_subscription(&prov, &n, (&w.hot, &w.pass)).unwrap();
    n.mine(20);
    status_subscription(&prov, Some(&n)).unwrap();
    n.set_tip(300_650);

    // First cancel attempt runs 1 bounded scan chunk; scan is NOT complete -> MUST report
    // "scan still in progress" instead of misleading "no funded subscription UTXO"!
    let err = cancel_subscription(&payer, &n, Some((&w.cold, &w.pass)), false).unwrap_err();
    assert!(
        err.contains("scan still in progress"),
        "expected 'scan still in progress' message, got: {err}"
    );
    assert!(
        !err.contains("no funded subscription UTXO"),
        "must not report misleading 'no funded subscription UTXO' while scan is incomplete: {err}"
    );

    // Dry-run cancel while scan is still in progress also reports scan_in_progress clearly.
    let dry = cancel_subscription(&payer, &n, None, true).unwrap();
    assert!(!dry.ok);
    assert_eq!(dry.status, "scan_in_progress");
    assert!(dry.message.contains("scan still in progress"));

    // Repeating cancel advances the persisted cursor until it finds the successor and cancels!
    let mut cancelled = false;
    for _ in 0..100 {
        match cancel_subscription(&payer, &n, Some((&w.cold, &w.pass)), false) {
            Ok(rep) => {
                assert!(rep.ok);
                cancelled = true;
                break;
            }
            Err(e) => {
                assert!(
                    e.contains("scan still in progress"),
                    "unexpected error while continuing scan: {e}"
                );
            }
        }
    }
    assert!(cancelled, "repeated cancel_subscription must complete scan and cancel");
    n.mine(20);
    let done = status_subscription(&payer, Some(&n)).unwrap();
    assert!(done.closed);
}
