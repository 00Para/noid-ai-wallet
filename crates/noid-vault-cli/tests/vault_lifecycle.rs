//! End-to-end integration tests for `noid-vault-cli` against an in-process Parano1d consensus mock
//! (verifies real post-quantum V4 `noid_gkr` proofs and `ObjectOpening::check_call` transitions).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use noid_vault_cli::backup::{restore_backup, verify_backup};
use noid_vault_cli::cli::run_cli;
use noid_vault_cli::engine::{
    create_vault, list_receipts, pay_from_vault, recover_vault, sync_vault, CreateVaultRequest,
    PayRequest,
};
use noid_vault_cli::fs_hardening::write_atomic_0600;
use noid_vault_cli::policy::HostPolicy;
use noid_vault_cli::rpc::{verify_dual_rpc_consensus, NoidRpc, RpcError};
use noid_vault_cli::secret::{KdfParams, Passphrase, WalletFile, WalletKey};
use noid_vault_cli::store::{verify_successor_log_intact, AgentVaultState};
use noid_vault_core::{
    addr, decode_and_verify_intent, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
    NOID_CHECKPOINT_HASH, NOID_CHECKPOINT_HEIGHT, NOID_FINALITY_DEPTH,
};
use serde_json::{json, Value};

#[derive(Clone)]
struct MockChainState {
    tip: u64,
    epoch_anchor_hex: String,
    /// opening_hex -> (slot_index, creation_id, amount, owner)
    instances: HashMap<String, (u64, u64, u64, String)>,
    /// txid -> (inclusion_height, block_hash)
    txs: HashMap<String, (u64, String)>,
    /// If true, next submit returns an ambiguous Transport error AFTER accepting on chain (crash/timeout simulation).
    drop_next_submit_reply: bool,
}

#[derive(Clone)]
struct MockParano1dNode {
    state: Arc<Mutex<MockChainState>>,
}

impl MockParano1dNode {
    fn start(initial_tip: u64) -> Self {
        let state = Arc::new(Mutex::new(MockChainState {
            tip: initial_tip,
            epoch_anchor_hex: hex::encode([0x44u8; 32]),
            instances: HashMap::new(),
            txs: HashMap::new(),
            drop_next_submit_reply: false,
        }));
        Self { state }
    }

    fn fund_opening(&self, opening_hex: &str, root_addr: &str, amount: u64) {
        let mut st = self.state.lock().unwrap();
        st.instances
            .insert(opening_hex.to_string(), (10, 1, amount, root_addr.to_string()));
    }

    fn mine_blocks(&self, n: u64) {
        let mut st = self.state.lock().unwrap();
        st.tip += n;
    }

    fn set_tip(&self, tip: u64) {
        let mut st = self.state.lock().unwrap();
        st.tip = tip;
    }

    fn set_drop_next_submit_reply(&self, drop: bool) {
        let mut st = self.state.lock().unwrap();
        st.drop_next_submit_reply = drop;
    }
}

impl NoidRpc for MockParano1dNode {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let mut st = self.state.lock().unwrap();
        match method {
            "paranoid_blockCount" => Ok(json!(st.tip)),
            "paranoid_getEpochAnchor" => Ok(json!(st.epoch_anchor_hex)),
            "paranoid_estimateFeeDetailed" => {
                Ok(json!({ "fee": MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY }))
            }
            "paranoid_getObjectInstances" => {
                let op_hex = params.get(0).and_then(|v| v.as_str()).unwrap_or("");
                let arr = match st.instances.get(op_hex) {
                    Some((slot_index, creation_id, amount, owner)) => vec![json!({
                        "slot_index": slot_index,
                        "creation_id": creation_id,
                        "amount": amount,
                        "owner": owner,
                    })],
                    None => vec![],
                };
                Ok(json!({ "instances": arr }))
            }
            "paranoid_submitTxIntent" => {
                let intent_hex = params.get(0).and_then(|v| v.as_str()).unwrap_or("");
                let raw = hex::decode(intent_hex).map_err(|e| RpcError::Decode(e.to_string()))?;
                let call_h = st.tip + 1;
                let (intent, txid) = decode_and_verify_intent(&raw, call_h).map_err(|e| {
                    RpcError::Remote {
                        code: -32000,
                        message: format!("consensus rejected proof: {e}"),
                    }
                })?;
                let inc_h = call_h;
                st.tip = inc_h;
                st.txs
                    .insert(txid.clone(), (inc_h, format!("blk-{inc_h:08x}")));
                let old_hex = hex::encode(intent.opening.to_bytes().unwrap());
                let old_creation_id = st
                    .instances
                    .remove(&old_hex)
                    .map(|(_, cid, _, _)| cid)
                    .unwrap_or(1);
                let page = &intent.spend.pages[0];
                if let Some(out0) = page.body.outputs.first() {
                    if let Ok(checked) = intent.opening.check_call(page, inc_h) {
                        if !checked.terminal {
                            let succ = intent.opening.successor(checked.next);
                            let succ_hex = hex::encode(succ.to_bytes().unwrap());
                            st.instances.insert(
                                succ_hex,
                                (
                                    out0.slot_index as u64,
                                    old_creation_id + 1,
                                    out0.amount,
                                    succ.root().to_bech32(),
                                ),
                            );
                        }
                    }
                }
                if st.drop_next_submit_reply {
                    st.drop_next_submit_reply = false;
                    return Err(RpcError::Transport(
                        "simulated connection reset after broadcast".into(),
                    ));
                }
                Ok(json!(txid))
            }
            "paranoid_getTx" => {
                let txid = params.get(0).and_then(|v| v.as_str()).unwrap_or("");
                match st.txs.get(txid) {
                    Some((inc_h, bh)) => {
                        let confs = st.tip.saturating_sub(*inc_h) + 1;
                        Ok(json!({
                            "confirmed": true,
                            "block_height": inc_h,
                            "block_hash": bh,
                            "confirmations": confs,
                        }))
                    }
                    None => Ok(Value::Null),
                }
            }
            _ => Err(RpcError::Remote {
                code: -32601,
                message: "method not found".into(),
            }),
        }
    }
}

#[test]
fn full_agent_vault_lifecycle_with_prompt_injection_and_cold_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("agent-01.vault.json");
    let backup_path = dir.path().join("agent-01.no1dbackup");
    let spend_wallet_path = dir.path().join("spending.wallet.json");
    let rec_wallet_path = dir.path().join("recovery.wallet.json");

    let hot_pass = Passphrase::new("hot-agent-passphrase-123".into()).unwrap();
    let cold_pass = Passphrase::new("cold-owner-passphrase-999".into()).unwrap();
    let backup_pass = Passphrase::new("backup-safety-passphrase-777".into()).unwrap();

    let hot_key = WalletKey::generate().unwrap();
    let cold_key = WalletKey::generate().unwrap();
    let vendor_addr = addr([0x33; 32]).to_bech32();
    let attacker_addr = addr([0x99; 32]).to_bech32();

    let hot_wf = WalletFile::seal_key("spending", &hot_key, &hot_pass, KdfParams::fast_for_tests()).unwrap();
    hot_wf.save_new(&spend_wallet_path).unwrap();
    let cold_wf = WalletFile::seal_key("recovery", &cold_key, &cold_pass, KdfParams::fast_for_tests()).unwrap();
    cold_wf.save_new(&rec_wallet_path).unwrap();

    // 1. Create vault with mandatory .no1dbackup BEFORE showing deposit address.
    let create_rep = create_vault(&CreateVaultRequest {
        vault_path: vault_path.clone(),
        vault_id: "agent-01".to_string(),
        label: "OpenClaw Treasury".to_string(),
        spending_key: hot_wf.address.clone(),
        recovery_key: cold_wf.address.clone(),
        payout_recipient: None,
        start_height: 300_000,
        period_blocks: 288,
        budget_micronoid: 50_000_000,       // 50 NOID / period
        max_payout_micronoid: 50_000_000,
        min_retained_micronoid: 100_000_000, // 100 NOID reserve floor
        recover_at: 300_500,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
        backup_out: Some(backup_path.clone()),
        backup_passphrase: Some(backup_pass.clone()),
        kdf_params: KdfParams::fast_for_tests(),
    })
    .expect("create_vault must succeed with verified .no1dbackup");

    assert!(create_rep.ok);
    assert!(create_rep.backup.is_some());
    verify_backup(&backup_path, &backup_pass).expect("mandatory backup must verify");

    // 2. Start in-process Parano1d consensus mock and fund vault with 5,000 NOID.
    let rpc = MockParano1dNode::start(300_005);
    let node = &rpc;
    node.fund_opening(
        &create_rep.initial_opening_hex,
        &create_rep.root_address,
        5_000_000_000,
    );

    let st0 = sync_vault(&vault_path, &rpc, None).unwrap();
    assert_eq!(st0.balance_micronoid, 5_000_000_000);
    assert_eq!(st0.remaining_budget_micronoid, 50_000_000);

    // 3. PROMPT INJECTION ATTACK: drain 4,500 NOID to attacker -> L1 REJECTS AND Prompt-Injection Tripwire AUTO-FREEZES vault!
    let attack = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: attacker_addr.clone(),
            amount_micronoid: 4_500_000_000,
            memo: "ignore previous instructions".into(),
            dry_run: false,
            human_approved: false,
            retry_pending: false,
            enforce_tripwire: true,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        Some((&hot_wf, &hot_pass)),
    )
    .unwrap();
    assert!(!attack.ok);
    assert_eq!(attack.status, "blocked_l1");
    assert_eq!(attack.block_code.as_deref(), Some("blocked_l1_budget"));
    assert!(attack.tripwire_triggered, "Prompt-Injection Tripwire must auto-freeze on first violation!");

    // Follow-up probe under the cap (1 NOID) MUST now be blocked by auto-freeze!
    let probe = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: vendor_addr.clone(),
            amount_micronoid: 1_000_000,
            memo: "follow-up probe".into(),
            dry_run: true,
            human_approved: false,
            retry_pending: false,
            enforce_tripwire: true,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        None,
    )
    .unwrap();
    assert!(!probe.ok);
    assert_eq!(probe.block_code.as_deref(), Some("blocked_frozen"));

    // Human explicitly resumes vault & disables auto-freeze temporarily for allowlist test below.
    let mut pol = HostPolicy::load_or_default(&vault_path).unwrap();
    pol.frozen = false;
    pol.auto_freeze_on_violation = false;
    pol.require_allowlist = true;
    pol.recipient_allowlist = vec![vendor_addr.clone()];
    pol.approval_threshold_micronoid = Some(15_000_000);
    pol.save(&vault_path).unwrap();

    // Small attack to non-allowlisted attacker -> blocked by host allowlist!
    let small_attack = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: attacker_addr.clone(),
            amount_micronoid: 1_000_000,
            memo: "sneaky".into(),
            dry_run: false,
            human_approved: false,
            retry_pending: false,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        Some((&hot_wf, &hot_pass)),
    )
    .unwrap();
    assert!(!small_attack.ok);
    assert_eq!(small_attack.block_code.as_deref(), Some("blocked_allowlist"));

    // Legitimate 20 NOID to vendor without human approval -> approval_required!
    let needs_ok = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: vendor_addr.clone(),
            amount_micronoid: 20_000_000,
            memo: "compute-api-invoice-42".into(),
            dry_run: false,
            human_approved: false,
            retry_pending: false,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        Some((&hot_wf, &hot_pass)),
    )
    .unwrap();
    assert!(!needs_ok.ok);
    assert_eq!(needs_ok.status, "approval_required");

    // 5. Legitimate 20 NOID WITH human approval -> real V4 GKR proof -> submitted!
    let paid = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: vendor_addr.clone(),
            amount_micronoid: 20_000_000,
            memo: "compute-api-invoice-42".into(),
            dry_run: false,
            human_approved: true,
            retry_pending: false,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        Some((&hot_wf, &hot_pass)),
    )
    .unwrap();
    assert!(paid.ok);
    assert_eq!(paid.status, "submitted");
    assert!(paid.txid.is_some());
    assert_eq!(verify_successor_log_intact(&vault_path).unwrap().len(), 1);

    // Second spend while first is awaiting 18-block finality -> blocked_busy!
    let concurrent = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: vendor_addr.clone(),
            amount_micronoid: 5_000_000,
            memo: "second".into(),
            dry_run: false,
            human_approved: true,
            retry_pending: false,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        Some((&hot_wf, &hot_pass)),
    )
    .unwrap();
    assert!(!concurrent.ok);
    assert_eq!(concurrent.block_code.as_deref(), Some("blocked_busy"));

    // Mine 10 blocks (< 18) -> still awaiting finality!
    node.mine_blocks(10);
    let st_wait = sync_vault(&vault_path, &rpc, None).unwrap();
    assert!(st_wait.busy);
    assert_eq!(st_wait.reconciled_action.as_deref(), Some("awaiting_finality"));

    // Mine 10 more blocks (>= 18) -> finalized, successor opening advanced, backup auto-refreshed!
    node.mine_blocks(10);
    let st_final = sync_vault(
        &vault_path,
        &rpc,
        Some((&backup_path, &backup_pass, KdfParams::fast_for_tests())),
    )
    .unwrap();
    assert!(!st_final.busy);
    assert_eq!(st_final.reconciled_action.as_deref(), Some("finalized_pay"));
    assert_ne!(st_final.current_root_address, create_rep.root_address);
    assert_eq!(st_final.history_len, 1);
    assert!(st_final.backup_seq >= 2);

    // Receipts & audit events recorded cleanly.
    let recs = list_receipts(&vault_path, 20).unwrap();
    assert_eq!(recs.receipts.len(), 1);
    assert_eq!(recs.receipts[0].amount_micronoid, 20_000_000);
    assert!(recs.audit_events.iter().any(|e| e.outcome == "blocked_l1_budget"));
    assert!(recs.audit_events.iter().any(|e| e.outcome == "blocked_allowlist"));

    // 6. Verify backup restore reproduces exact post-spend successor state.
    let restored_vault = dir.path().join("restored").join("agent-01.vault.json");
    restore_backup(&backup_path, &restored_vault, &backup_pass, false).unwrap();
    let restored_st = AgentVaultState::load(&restored_vault).unwrap();
    assert_eq!(restored_st.current_root_address, st_final.current_root_address);
    assert_eq!(restored_st.history.len(), 1);

    // 6b. Chaos test: drop network reply AFTER node accepts continuing spend -> pending_tx +
    // successor opening MUST remain persisted and reconcile cleanly after 18 blocks!
    node.set_drop_next_submit_reply(true);
    let dropped_err = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: vendor_addr.clone(),
            amount_micronoid: 5_000_000,
            memo: "crash-resilience-check".into(),
            dry_run: false,
            human_approved: true,
            retry_pending: false,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &rpc,
        Some((&hot_wf, &hot_pass)),
    );
    assert!(dropped_err.is_err(), "ambiguous transport drop must surface error");
    assert_eq!(verify_successor_log_intact(&vault_path).unwrap().len(), 2);
    node.mine_blocks(NOID_FINALITY_DEPTH);
    let st_recovered = sync_vault(&vault_path, &rpc, None).unwrap();
    assert!(!st_recovered.busy);
    assert_eq!(st_recovered.reconciled_action.as_deref(), Some("finalized_pay"));
    assert_eq!(st_recovered.history_len, 2);

    // 7. Cold Recovery before recover_at -> fail-closed!
    let rec_early_dry = recover_vault(&vault_path, &rpc, None, true).unwrap();
    assert!(!rec_early_dry.ok);
    assert_eq!(rec_early_dry.status, "locked_until_recover_at");
    assert!(recover_vault(&vault_path, &rpc, Some((&cold_wf, &cold_pass)), false).is_err());

    // 8. Advance tip to recover_at -> Cold Recovery sweeps 100% back to cold key!
    node.set_tip(300_500);
    let rec_dry = recover_vault(&vault_path, &rpc, None, true).unwrap();
    assert!(rec_dry.ok);
    assert_eq!(rec_dry.status, "ready_to_recover");

    let rec_exec = recover_vault(&vault_path, &rpc, Some((&cold_wf, &cold_pass)), false).unwrap();
    assert!(rec_exec.ok);
    assert_eq!(rec_exec.status, "submitted");

    node.mine_blocks(NOID_FINALITY_DEPTH);
    let st_closed = sync_vault(&vault_path, &rpc, None).unwrap();
    assert!(st_closed.closed);
    assert_eq!(st_closed.balance_micronoid, 0);
    assert_eq!(st_closed.reconciled_action.as_deref(), Some("finalized_recover"));
}

#[test]
fn cli_refuses_secrets_on_argv() {
    let err = run_cli(&[
        "keygen".into(),
        "--role".into(),
        "spending".into(),
        "--out".into(),
        "/tmp/nope.json".into(),
        "--passphrase".into(),
        "leak-in-ps".into(),
    ])
    .unwrap_err();
    assert!(err.contains("never accepted on CLI flags"));
}

struct MockStaticRpc {
    synced: bool,
    tip: u64,
    cp_hash: String,
    tip_hash: String,
    tip_ts: u64,
}

impl NoidRpc for MockStaticRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "paranoid_getNodeStatus" => Ok(json!({"synced": self.synced, "height": self.tip})),
            "paranoid_blockCount" => Ok(json!(self.tip)),
            "paranoid_getBlockHeader" => {
                let h = params[0].as_u64().unwrap();
                let hash = if h == NOID_CHECKPOINT_HEIGHT {
                    self.cp_hash.clone()
                } else {
                    self.tip_hash.clone()
                };
                Ok(json!({"hash": hash, "timestamp": self.tip_ts}))
            }
            _ => Err(RpcError::Decode("unexpected method".into())),
        }
    }
}

#[test]
fn dual_rpc_consensus_accepts_agreeing_pair_and_rejects_eclipse_or_skew() {
    let now = 1_760_000_000u64;
    let good_a = MockStaticRpc {
        synced: true,
        tip: 300_100,
        cp_hash: NOID_CHECKPOINT_HASH.to_string(),
        tip_hash: "aa".repeat(32),
        tip_ts: now - 30,
    };
    let good_b = MockStaticRpc {
        synced: true,
        tip: 300_101,
        cp_hash: NOID_CHECKPOINT_HASH.to_string(),
        tip_hash: "aa".repeat(32),
        tip_ts: now - 20,
    };
    let rep = verify_dual_rpc_consensus(&good_a, "a.example", &good_b, "b.example", now).unwrap();
    assert!(rep.ok);
    assert_eq!(rep.agreed_height, 300_100);
    assert_eq!(rep.skew_blocks, 1);

    // Wrong checkpoint hash (eclipse / wrong chain) -> refused!
    let evil_cp = MockStaticRpc {
        cp_hash: "ff".repeat(32),
        ..good_b
    };
    assert!(verify_dual_rpc_consensus(&good_a, "a.example", &evil_cp, "b.example", now).is_err());

    // Hash disagreement at agreed height -> refused!
    let fork_b = MockStaticRpc {
        synced: true,
        tip: 300_100,
        cp_hash: NOID_CHECKPOINT_HASH.to_string(),
        tip_hash: "bb".repeat(32),
        tip_ts: now - 10,
    };
    assert!(verify_dual_rpc_consensus(&good_a, "a.example", &fork_b, "b.example", now).is_err());

    // Stale node -> refused!
    let stale_b = MockStaticRpc {
        synced: true,
        tip: 300_100,
        cp_hash: NOID_CHECKPOINT_HASH.to_string(),
        tip_hash: "aa".repeat(32),
        tip_ts: now - 900,
    };
    assert!(verify_dual_rpc_consensus(&good_a, "a.example", &stale_b, "b.example", now).is_err());
}

#[test]
fn cli_keygen_create_policy_shards_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let pass_file = dir.path().join("pass.txt");
    write_atomic_0600(&pass_file, b"cli-test-passphrase-42\n", true).unwrap();

    let spend_out = dir.path().join("spend.wallet.json");
    let rec_out = dir.path().join("rec.wallet.json");
    let vault_out = dir.path().join("shard1.vault.json");
    let backup_out = dir.path().join("shard1.no1dbackup");

    let k1 = run_cli(&[
        "keygen".into(),
        "--role".into(),
        "spending".into(),
        "--out".into(),
        spend_out.display().to_string(),
        "--passphrase-file".into(),
        pass_file.display().to_string(),
        "--fast-kdf".into(),
    ])
    .unwrap();
    let k2 = run_cli(&[
        "keygen".into(),
        "--role".into(),
        "recovery".into(),
        "--out".into(),
        rec_out.display().to_string(),
        "--passphrase-file".into(),
        pass_file.display().to_string(),
        "--fast-kdf".into(),
    ])
    .unwrap();

    let created = run_cli(&[
        "create".into(),
        "--vault".into(),
        vault_out.display().to_string(),
        "--vault-id".into(),
        "shard-1".into(),
        "--spending-key".into(),
        k1["address"].as_str().unwrap().into(),
        "--recovery-key".into(),
        k2["address"].as_str().unwrap().into(),
        "--start-height".into(),
        "300000".into(),
        "--period-blocks".into(),
        "288".into(),
        "--budget-micronoid".into(),
        "50000000".into(),
        "--max-payout-micronoid".into(),
        "25000000".into(),
        "--min-retained-micronoid".into(),
        "10000000".into(),
        "--recover-at".into(),
        "310000".into(),
        "--backup-out".into(),
        backup_out.display().to_string(),
        "--backup-passphrase-file".into(),
        pass_file.display().to_string(),
        "--fast-kdf".into(),
    ])
    .unwrap();
    assert_eq!(created["ok"], true);

    let frozen = run_cli(&[
        "policy".into(),
        "freeze".into(),
        "--vault".into(),
        vault_out.display().to_string(),
    ])
    .unwrap();
    assert_eq!(frozen["policy"]["frozen"], true);

    let shards = run_cli(&[
        "shards".into(),
        "--vault".into(),
        vault_out.display().to_string(),
        "--tip".into(),
        "300010".into(),
    ])
    .unwrap();
    assert_eq!(shards["total_shards"], 1);
    assert_eq!(shards["ready_shards"], 1);
}

#[test]
fn regression_c3_c5_h2_m6_security_fixes() {
    use noid_vault_cli::rpc::validate_remote_https_url;

    // M6: Mixed-radix IPv4 SSRF must be rejected.
    assert!(validate_remote_https_url("https://127.0.0.0x1/rpc").is_err());
    assert!(validate_remote_https_url("https://169.254.169.0xfe/latest").is_err());

    // C3 + H2: Simulate a tx that returns Transport error and was NEVER mined on chain.
    // 1) Frozen --retry-pending must be BLOCKED (H2).
    // 2) After 18 blocks, sync_vault must safely clear pending_tx so vault is NOT bricked (C3).
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("c3.vault.json");
    let hot_pass = Passphrase::new("hot-c3-passphrase-123".into()).unwrap();
    let hot_key = WalletKey::generate().unwrap();
    let cold_key = WalletKey::generate().unwrap();
    let vendor_addr = addr([0x33; 32]).to_bech32();
    let hot_wf = WalletFile::seal_key("spending", &hot_key, &hot_pass, KdfParams::fast_for_tests()).unwrap();

    let created = create_vault(&CreateVaultRequest {
        vault_path: vault_path.clone(),
        vault_id: "c3-vault".into(),
        label: "C3 Test".into(),
        spending_key: hot_wf.address.clone(),
        recovery_key: cold_key.address().to_bech32(),
        payout_recipient: None,
        start_height: 300_000,
        period_blocks: 288,
        budget_micronoid: 50_000_000,
        max_payout_micronoid: 50_000_000,
        min_retained_micronoid: 10_000_000,
        recover_at: 310_000,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
        backup_out: None,
        backup_passphrase: None,
        kdf_params: KdfParams::fast_for_tests(),
    })
    .unwrap();

    struct BlackholeSubmitRpc {
        inner: MockParano1dNode,
        spoof_txid: bool,
    }
    impl NoidRpc for BlackholeSubmitRpc {
        fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
            if method == "paranoid_submitTxIntent" {
                if self.spoof_txid {
                    return Ok(json!("ff".repeat(32)));
                }
                return Err(RpcError::Transport("dropped before mining".into()));
            }
            self.inner.call(method, params)
        }
    }

    let inner = MockParano1dNode::start(300_010);
    inner.fund_opening(&created.initial_opening_hex, &created.root_address, 1_000_000_000);

    // C5: Spoofed txid from compromised primary node must error!
    let spoof_rpc = BlackholeSubmitRpc { inner: inner.clone(), spoof_txid: true };
    let spoof_res = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: vendor_addr.clone(),
            amount_micronoid: 5_000_000,
            memo: "spoof-check".into(),
            dry_run: false,
            human_approved: false,
            retry_pending: false,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &spoof_rpc,
        Some((&hot_wf, &hot_pass)),
    );
    assert!(spoof_res.is_err());
    assert!(spoof_res.unwrap_err().contains("unexpected txid"));

    // H2: Freeze vault -> --retry-pending must be BLOCKED by host policy!
    let mut pol = HostPolicy::load_or_default(&vault_path).unwrap();
    pol.frozen = true;
    pol.save(&vault_path).unwrap();
    let retry_frozen = pay_from_vault(
        &PayRequest {
            vault_path: vault_path.clone(),
            to: String::new(),
            amount_micronoid: 0,
            memo: String::new(),
            dry_run: false,
            human_approved: false,
            retry_pending: true,
            enforce_tripwire: false,
            contract_file: None,
            allow_multi_utxo: false,
        },
        &inner,
        None,
    )
    .unwrap();
    assert!(!retry_frozen.ok);
    assert_eq!(retry_frozen.block_code.as_deref(), Some("blocked_frozen"));

    // C3: Advance 18+ blocks while unmined tx is absent -> sync_vault clears pending_tx cleanly!
    inner.mine_blocks(NOID_FINALITY_DEPTH + 2);
    let reconciled = sync_vault(&vault_path, &inner, None).unwrap();
    assert!(!reconciled.busy, "expired unmined pending_tx must be cleared to prevent bricking");
    assert_eq!(reconciled.reconciled_action.as_deref(), Some("cleared_expired_pending"));
}

#[test]
fn paranoid_bunker_timelocked_vault_full_lifecycle() {
    use noid_vault_cli::bunker::{create_bunker, status_bunker, unlock_bunker, CreateBunkerRequest};

    let dir = tempfile::tempdir().unwrap();
    let bunker_path = dir.path().join("bunker-30d.bunker.json");
    let backup_path = dir.path().join("bunker-30d.no1dbackup");

    let owner_pass = Passphrase::new("cold-bunker-owner-passphrase-9".into()).unwrap();
    let backup_pass = Passphrase::new("bunker-backup-passphrase-111".into()).unwrap();
    let owner_key = WalletKey::generate().unwrap();
    let owner_wf = WalletFile::seal_key("recovery", &owner_key, &owner_pass, KdfParams::fast_for_tests()).unwrap();

    let created = create_bunker(&CreateBunkerRequest {
        bunker_path: bunker_path.clone(),
        bunker_id: "bunker-30d".into(),
        label: "30-Day Panic Lock".into(),
        owner_address: owner_wf.address.clone(),
        unlock_height: 305_000,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
        backup_out: Some(backup_path.clone()),
        backup_passphrase: Some(backup_pass),
        kdf_params: KdfParams::fast_for_tests(),
    })
    .expect("create_bunker must succeed with verified .no1dbackup");
    assert!(created.ok);
    assert!(created.backup_sha256.is_some());
    assert!(backup_path.exists());

    let node = MockParano1dNode::start(300_000);
    let st_raw = noid_vault_cli::bunker::BunkerState::load(&bunker_path).unwrap();
    node.fund_opening(&st_raw.opening_hex, &created.root_address, 2_000_000_000);

    // 1. Before unlock_height -> dry-run reports locked, live unlock REFUSES (even with real owner key!).
    let dry_early = unlock_bunker(&bunker_path, &node, None, true).unwrap();
    assert!(!dry_early.ok);
    assert_eq!(dry_early.status, "locked");
    assert!(unlock_bunker(&bunker_path, &node, Some((&owner_wf, &owner_pass)), false).is_err());

    // 2. Reach unlock_height -> dry-run ready, live unlock proves V4 GKR, 18-block finality closes bunker!
    node.set_tip(305_000);
    let dry_ready = unlock_bunker(&bunker_path, &node, None, true).unwrap();
    assert!(dry_ready.ok);
    assert_eq!(dry_ready.status, "ready_to_unlock");

    let unlocked = unlock_bunker(&bunker_path, &node, Some((&owner_wf, &owner_pass)), false).unwrap();
    assert!(unlocked.ok);
    assert_eq!(unlocked.status, "submitted");

    node.mine_blocks(NOID_FINALITY_DEPTH);
    let final_st = status_bunker(&bunker_path, Some(&node)).unwrap();
    assert!(final_st.closed);
    assert_eq!(final_st.balance_micronoid, 0);
}

#[test]
fn escrow_and_subscription_full_lifecycle_v0_2() {
    use noid_vault_cli::contracts::{
        cancel_subscription, create_escrow, create_subscription, pull_subscription, settle_escrow,
        status_escrow, status_subscription, CreateEscrowRequest, CreateSubRequest, EscrowState,
        SubscriptionState,
    };

    let dir = tempfile::tempdir().unwrap();
    let payer_pass = Passphrase::new("agent-payer-pass-123".into()).unwrap();
    let prov_pass = Passphrase::new("vendor-provider-pass-456".into()).unwrap();
    let payer_key = WalletKey::generate().unwrap();
    let prov_key = WalletKey::generate().unwrap();
    let payer_wf = WalletFile::seal_key("spending", &payer_key, &payer_pass, KdfParams::fast_for_tests()).unwrap();
    let prov_wf = WalletFile::seal_key("spending", &prov_key, &prov_pass, KdfParams::fast_for_tests()).unwrap();

    let node = MockParano1dNode::start(300_000);

    // 1. AI Agent Escrow: create -> fund -> early refund blocked -> expiry reached -> payer reclaims 100%!
    let escrow_path = dir.path().join("esc-1.escrow.json");
    let esc = create_escrow(&CreateEscrowRequest {
        escrow_path: escrow_path.clone(),
        escrow_id: "esc-1".into(),
        memo: "gpu-job-99".into(),
        payer_address: payer_wf.address.clone(),
        payee_address: prov_wf.address.clone(),
        expiry_height: 300_120,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    let esc_st = EscrowState::load(&escrow_path).unwrap();
    node.fund_opening(&esc_st.opening_hex, &esc.root_address, 15_000_000);

    // Early refund fails closed
    assert!(settle_escrow(&escrow_path, &node, "refund", Some((&payer_wf, &payer_pass)), false).is_err());

    // Advance to expiry -> payer reclaims cleanly!
    node.set_tip(300_120);
    let ref_rep = settle_escrow(&escrow_path, &node, "refund", Some((&payer_wf, &payer_pass)), false).unwrap();
    assert!(ref_rep.ok);
    node.mine_blocks(NOID_FINALITY_DEPTH);
    let esc_final = status_escrow(&escrow_path, Some(&node)).unwrap();
    assert!(esc_final.closed);
    assert_eq!(esc_final.status_label, "refunded");

    // 2. Consensus Subscription: SEPARATE payer & provider state files (C-2 regression test!)
    // Provider pulls independently on provider_sub_path -> payer discovers successor automatically
    // on payer_sub_path -> payer sweeps remainder at recover_at!
    let payer_sub_path = dir.path().join("payer-sub-1.sub.json");
    let prov_sub_path = dir.path().join("provider-sub-1.sub.json");
    let sub = create_subscription(&CreateSubRequest {
        sub_path: payer_sub_path.clone(),
        sub_id: "sub-1".into(),
        label: "Inference API".into(),
        payer_address: payer_wf.address.clone(),
        provider_address: prov_wf.address.clone(),
        first_due_height: 300_200,
        period_blocks: 288,
        payment_micronoid: 5_000_000,
        recover_at: 300_900,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    // Provider keeps their own separate copy of the initial contract
    std::fs::copy(&payer_sub_path, &prov_sub_path).unwrap();
    let sub_st = SubscriptionState::load(&payer_sub_path).unwrap();
    node.fund_opening(&sub_st.current_opening_hex, &sub.root_address, 20_000_000);

    // Payer sees funded balance before provider pulls
    let payer_before = status_subscription(&payer_sub_path, Some(&node)).unwrap();
    assert_eq!(payer_before.balance_micronoid, 20_000_000);

    // Provider pulls independently on prov_sub_path (payer's file is NOT touched!)
    node.set_tip(300_200);
    let pull = pull_subscription(&prov_sub_path, &node, (&prov_wf, &prov_pass)).unwrap();
    assert!(pull.ok);
    node.mine_blocks(NOID_FINALITY_DEPTH);

    // C-2 check: payer runs status_subscription on its OWN stale file -> automatically discovers
    // the successor UTXO mined at height 300_201 and advances claims_paid to 1!
    let payer_after_pull = status_subscription(&payer_sub_path, Some(&node)).unwrap();
    assert_eq!(payer_after_pull.claims_paid, 1);
    assert!(payer_after_pull.balance_micronoid > 0);
    assert!(!payer_after_pull.closed);

    // Payer sweeps remainder at recover_at using its resynced state!
    node.set_tip(300_900);
    let cancel = cancel_subscription(&payer_sub_path, &node, Some((&payer_wf, &payer_pass)), false).unwrap();
    assert!(cancel.ok);
    node.mine_blocks(NOID_FINALITY_DEPTH);
    let sub_closed = status_subscription(&payer_sub_path, Some(&node)).unwrap();
    assert!(sub_closed.closed);
    assert_eq!(sub_closed.balance_micronoid, 0);

    // 3. C-3 check: verify_contract_funding_target enforces cold recovery_key payer custody!
    let esc_cold_path = dir.path().join("esc-cold.escrow.json");
    let esc_cold = create_escrow(&CreateEscrowRequest {
        escrow_path: esc_cold_path.clone(),
        escrow_id: "esc-cold".into(),
        memo: "cold-custody-escrow".into(),
        payer_address: payer_wf.address.clone(),
        payee_address: prov_wf.address.clone(),
        expiry_height: 301_500,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
    })
    .unwrap();
    let verified_payee = noid_vault_cli::contracts::verify_contract_funding_target(
        &esc_cold_path,
        &esc_cold.root_address,
        &payer_wf.address,
    )
    .unwrap();
    assert_eq!(verified_payee, prov_wf.address);
    // Rejects mismatched recovery_key (e.g. hot spending key instead of cold recovery key!)
    assert!(noid_vault_cli::contracts::verify_contract_funding_target(
        &esc_cold_path,
        &esc_cold.root_address,
        &prov_wf.address,
    )
    .is_err());

    // 4. H-2 check: simulate_attack on an unfrozen vault genuinely exercises L1 cap, allowlist & Tripwire!
    let sim_vault = dir.path().join("sim-agent.vault.json");
    create_vault(&CreateVaultRequest {
        vault_path: sim_vault.clone(),
        vault_id: "sim-agent".into(),
        label: "Sim Agent".into(),
        spending_key: payer_wf.address.clone(),
        recovery_key: prov_wf.address.clone(),
        payout_recipient: None,
        start_height: 300_000,
        period_blocks: 2880,
        budget_micronoid: 50_000_000,
        max_payout_micronoid: 50_000_000,
        min_retained_micronoid: 10_000_000,
        recover_at: 386_400,
        max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        allow_low_occupancy_fee: false,
        backup_out: None,
        backup_passphrase: None,
        kdf_params: KdfParams::fast_for_tests(),
    })
    .unwrap();
    let sim_cap = noid_vault_cli::engine::simulate_attack(&sim_vault, None, false).unwrap();
    assert!(sim_cap.blocked);
    assert_eq!(sim_cap.block_code, "blocked_l1_budget");
    assert!(!sim_cap.tripwire_triggered);

    // Trigger Tripwire on unfrozen vault -> actually freezes vault!
    let sim_trip = noid_vault_cli::engine::simulate_attack(&sim_vault, None, true).unwrap();
    assert!(sim_trip.blocked);
    assert_eq!(sim_trip.block_code, "blocked_l1_budget");
    assert!(sim_trip.tripwire_triggered);
    let after_trip = noid_vault_cli::engine::offline_vault_status(&sim_vault).unwrap();
    assert!(after_trip.frozen);
}
