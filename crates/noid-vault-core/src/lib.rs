//! Parano1d L1 `period_budget_wallet` guardrail core for NOID AI Wallet.
//!
//! Pure, offline, deterministic consensus primitives:
//! - Stock-wallet key derivation (`derive_bytes` / `addr_derived`)
//! - Height-aware post-quantum `noid_gkr` authorization version (`V3` / `V4`)
//! - Fail-closed `period_budget_wallet` parameter & 699-byte `ObjectOpening` validation (`mm_vault`)
//! - Pre-deposit safety invariant verifier (`VaultSanityReport`)

use noid_gkr::wallet_authorization::WalletAuthorizationBundle;
use noid_poseidon2b::primitives::{derive_address, Address, SpendSecret};
use noid_tx::experimental_object::{ObjectIntent, ObjectOpening};
use noid_tx::{hash_paged_spend, OwnerAuthorizationVersion, PagedSpendIntent, TxPage};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub mod bunker;
pub mod contracts;
pub mod mm_vault;

pub use bunker::{
    build_paranoid_bunker, check_bunker_opening, check_bunker_params, prove_bunker_unlock,
    BunkerSanityReport, CompiledParanoidBunker, ParanoidBunkerParams, ProvenBunkerUnlock,
    PARANOID_BUNKER_KIND,
};
pub use contracts::{
    build_escrow, build_subscription, check_escrow_opening, check_escrow_params,
    check_subscription_opening, check_subscription_params, derive_subscription_successor,
    prove_escrow_claim, prove_escrow_refund, prove_subscription_cancel, prove_subscription_pull,
    subscription_counters, CompiledEscrow, CompiledSubscription, EscrowParams, EscrowSanityReport,
    ProvenSubscriptionPull, ProvenTerminalCall, SubscriptionParams, SubscriptionSanityReport,
    ESCROW_KIND, MAX_CONTRACT_FEE_CAP, SUBSCRIPTION_KIND,
};

pub use mm_vault::{
    build_continuing_noop, build_continuing_spend, build_mm_vault, build_recovery_close,
    check_mm_vault_opening, check_mm_vault_params, prove_continuing_spend, prove_recovery_close,
    state_counters, verify_mm_vault_call, CompiledMmVault, MmVaultCallError, MmVaultGuardError,
    MmVaultParams, ProvenContinuingSpend, ProvenRecoveryClose, MIN_CONTINUING_PAYMENT_FEE_BASE,
    MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY, MM_VAULT_KIND, MM_VAULT_OPENING_BYTES,
};

/// 1 NOID = 1,000,000 μNOID.
pub const MICRONOID_PER_NOID: u64 = 1_000_000;

/// Parano1d mainnet finality depth (18 blocks).
pub const NOID_FINALITY_DEPTH: u64 = 18;

/// Parano1d epoch length in blocks (288 blocks).
pub const NOID_EPOCH_BLOCKS: u64 = 288;

/// Parano1d block-pruning horizon warning threshold (42 blocks).
pub const NOID_PRUNING_HORIZON_BLOCKS: u64 = 42;

/// Mainnet v2.1 / owner-authorization V4 activation height.
pub const V2_1_ACTIVATION_HEIGHT: u64 = 279_370;

/// Minimum close fee for a 1-in/1-out terminal close: `5_000 + 100 + 700 = 5_800` μNOID.
pub const MIN_CLOSE_FEE: u64 = 5_000 + 100 + 700;

/// Mainnet pinned checkpoint used for dual-RPC chain-identity verification.
pub const NOID_CHECKPOINT_HEIGHT: u64 = 279_370;
pub const NOID_CHECKPOINT_HASH: &str =
    "a7768d60f66e1d62cab08351a0ec38b7bf6df5554129e59574d566b727a7c654";

/// `Addr(s)`: consensus address derivation from a 32-byte spend secret.
pub fn addr(secret: [u8; 32]) -> Address {
    derive_address(&SpendSecret::from_bytes(secret))
}

/// Lowercase hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Stock-wallet Poseidon2b key derivation: `Derive(m, index)`.
/// Matches `vendor/parano1d/noid_node/src/wallet/keystore.rs::MasterSecret::derive_spend_secret`.
pub fn derive_bytes(m: &[u8; 32], index: u32) -> Zeroizing<[u8; 32]> {
    use noid_core::{Block128, TowerField};
    use noid_poseidon2b::native::compression::Poseidon2bSponge;

    let mut sponge = Poseidon2bSponge::with_iv([Block128::ZERO; 2]);
    sponge.absorb(Block128::from(u128::from_le_bytes(
        m[..16].try_into().expect("16 bytes"),
    )));
    sponge.absorb(Block128::from(u128::from_le_bytes(
        m[16..].try_into().expect("16 bytes"),
    )));
    sponge.absorb(Block128::from(index as u128));
    sponge.absorb(Block128::from(0x6E6F69642D64657269_u128)); // "noid-deri"
    Zeroizing::new(sponge.finalize())
}

/// `Addr(Derive(m, index))`: address shown by the stock Parano1d wallet for master secret `m`.
pub fn addr_derived(m: &[u8; 32], index: u32) -> Address {
    let derived = derive_bytes(m, index);
    addr(*derived)
}

/// Height-aware owner-authorization proof version (`V3` before 279,370; `V4` from 279,370 on).
pub fn auth_version_at(height: u64) -> OwnerAuthorizationVersion {
    if height >= V2_1_ACTIVATION_HEIGHT {
        OwnerAuthorizationVersion::V4
    } else {
        OwnerAuthorizationVersion::V3
    }
}

/// Encode a proven vault call into Parano1d's exact wire `ObjectIntent` bytes + canonical txid.
pub fn encode_vault_intent(
    opening: &ObjectOpening,
    page: &TxPage,
    bundle: &WalletAuthorizationBundle,
) -> Result<(Vec<u8>, String), String> {
    let auth = bundle
        .to_bytes()
        .map_err(|e| format!("encode authorization bundle: {e:?}"))?;
    let spend = PagedSpendIntent::new(vec![page.clone()], auth)
        .map_err(|e| format!("build PagedSpendIntent: {e:?}"))?;
    let txid_bytes = hash_paged_spend(&spend.pages)
        .map_err(|e| format!("hash paged spend txid: {e:?}"))?
        .0;
    let bytes = ObjectIntent {
        opening: opening.clone(),
        spend,
    }
    .to_bytes()
    .map_err(|e| format!("encode ObjectIntent: {e:?}"))?;
    Ok((bytes, hex(&txid_bytes)))
}

/// Decode a Parano1d wire `ObjectIntent`, verify its post-quantum `noid_gkr` proof and consensus
/// transition at `call_height` (supports both `period_budget_wallet` and `timelocked_vault`),
/// and return `(intent, canonical_txid_hex)`.
pub fn decode_and_verify_intent(
    bytes: &[u8],
    call_height: u64,
) -> Result<(ObjectIntent, String), String> {
    use noid_gkr::wallet_authorization::verify_experimental_object_authorization_for_version;

    let intent =
        ObjectIntent::from_bytes(bytes).map_err(|e| format!("decode ObjectIntent: {e:?}"))?;
    let page = intent
        .spend
        .pages
        .first()
        .ok_or_else(|| "ObjectIntent has no TxPage".to_string())?;
    let bundle = WalletAuthorizationBundle::from_bytes(&intent.spend.authorization_bytes)
        .map_err(|e| format!("decode WalletAuthorizationBundle: {e:?}"))?;
    intent
        .opening
        .check_call(page, call_height)
        .map_err(|e| format!("consensus check_call failed: {e:?}"))?;
    verify_experimental_object_authorization_for_version(
        page,
        &intent.opening,
        call_height,
        &bundle,
        auth_version_at(call_height),
    )
    .map_err(|e| format!("verify GKR authorization failed: {e:?}"))?;
    let txid_bytes = hash_paged_spend(&intent.spend.pages)
        .map_err(|e| format!("hash paged spend txid: {e:?}"))?
        .0;
    Ok((intent, hex(&txid_bytes)))
}

/// Parse a canonical Parano1d bech32m address (`o1...` / `noid1...`), rejecting whitespace or
/// malformed strings fail-closed.
pub fn parse_noid_address(raw: &str) -> Result<Address, String> {
    if raw.is_empty() || raw != raw.trim() || raw.len() > 128 {
        return Err("invalid Parano1d address format".to_string());
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Parano1d address contains whitespace or control characters".to_string());
    }
    Address::parse(raw).map_err(|e| format!("invalid Parano1d address: {e}"))
}

/// Deterministic pre-deposit safety audit report run before displaying a vault deposit address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSanityReport {
    pub ok: bool,
    pub fee_floor_ok: bool,
    pub peak_occupancy_fee_ok: bool,
    pub distinct_keys_ok: bool,
    pub schedule_ok: bool,
    pub reserve_floor_ok: bool,
    pub opening_verified_ok: bool,
    pub opening_bytes: usize,
    pub max_single_payout_micronoid: u64,
    pub total_periods_estimate: u64,
    pub warnings: Vec<String>,
}

/// Run the full fail-closed parameter + compiled-opening invariant audit for an Agent Vault.
/// Refuses to produce a report if any consensus or safety invariant fails.
pub fn audit_vault_before_deposit(
    params: &MmVaultParams,
    allow_low_occupancy_fee: bool,
) -> Result<(CompiledMmVault, VaultSanityReport), MmVaultGuardError> {
    check_mm_vault_params(params)?;
    let compiled = build_mm_vault(params)?;
    check_mm_vault_opening(compiled.opening())?;

    let peak_occupancy_fee_ok =
        params.max_fee_micronoid >= MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
    if !peak_occupancy_fee_ok && !allow_low_occupancy_fee {
        return Err(MmVaultGuardError::BadParams(format!(
            "max_fee_micronoid ({}) is below peak 8x occupancy floor ({}); raise max_fee_micronoid to avoid stranded spends during congestion",
            params.max_fee_micronoid, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
        )));
    }

    let mut warnings = Vec::new();
    if !peak_occupancy_fee_ok {
        warnings.push(format!(
            "max_fee_micronoid ({}) is below 8x occupancy floor ({})",
            params.max_fee_micronoid, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
        ));
    }
    if params.period_blocks < NOID_FINALITY_DEPTH || params.period_blocks > 259_200 {
        return Err(MmVaultGuardError::BadParams(format!(
            "period_blocks ({}) must be between {} (18-block finality) and 259200 (~90d)",
            params.period_blocks, NOID_FINALITY_DEPTH
        )));
    }
    let span = params.recover_at.saturating_sub(params.start_height);
    if span > 3_650 * 2_880 {
        return Err(MmVaultGuardError::BadParams(format!(
            "recovery span ({span} blocks) exceeds 3650-day maximum (10512000 blocks)"
        )));
    }

    let max_single_payout_micronoid = params
        .max_payout_micronoid
        .min(params.budget_micronoid.saturating_sub(MIN_CONTINUING_PAYMENT_FEE_BASE));
    let total_periods_estimate = span.div_ceil(params.period_blocks);

    let report = VaultSanityReport {
        ok: true,
        fee_floor_ok: params.max_fee_micronoid >= MIN_CONTINUING_PAYMENT_FEE_BASE
            && params.max_fee_micronoid >= MIN_CLOSE_FEE,
        peak_occupancy_fee_ok,
        distinct_keys_ok: params.spending_key != params.recovery_key,
        schedule_ok: params.start_height < params.recover_at && params.period_blocks > 0,
        reserve_floor_ok: params.min_retained_micronoid > params.max_fee_micronoid,
        opening_verified_ok: compiled.opening_bytes().len() == MM_VAULT_OPENING_BYTES,
        opening_bytes: compiled.opening_bytes().len(),
        max_single_payout_micronoid,
        total_periods_estimate,
        warnings,
    };

    Ok((compiled, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_params() -> MmVaultParams {
        MmVaultParams {
            spending_key: addr([0x11; 32]),
            recovery_key: addr([0x22; 32]),
            payout_recipient: None,
            start_height: 300_000,
            period_blocks: 288,
            budget_micronoid: 50_000_000,      // 50 NOID
            max_payout_micronoid: 25_000_000,  // 25 NOID
            min_retained_micronoid: 1_000_000, // 1 NOID reserve
            recover_at: 310_000,
            max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        }
    }

    #[test]
    fn audit_vault_accepts_valid_agent_vault() {
        let p = sample_params();
        let (compiled, report) = audit_vault_before_deposit(&p, false).expect("valid vault");
        assert!(report.ok);
        assert!(report.fee_floor_ok);
        assert!(report.peak_occupancy_fee_ok);
        assert!(report.distinct_keys_ok);
        assert!(report.schedule_ok);
        assert!(report.reserve_floor_ok);
        assert!(report.opening_verified_ok);
        assert_eq!(report.opening_bytes, 699);
        assert_eq!(compiled.opening_bytes().len(), 699);
    }

    #[test]
    fn audit_vault_rejects_same_spending_and_recovery_key() {
        let mut p = sample_params();
        p.recovery_key = p.spending_key;
        assert!(audit_vault_before_deposit(&p, false).is_err());
    }

    #[test]
    fn audit_vault_rejects_below_peak_occupancy_fee_by_default() {
        let mut p = sample_params();
        p.max_fee_micronoid = MIN_CONTINUING_PAYMENT_FEE_BASE;
        assert!(audit_vault_before_deposit(&p, false).is_err());
        let (_compiled, report) = audit_vault_before_deposit(&p, true).expect("opt-in low fee");
        assert!(!report.peak_occupancy_fee_ok);
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn auth_version_switches_at_v2_1_activation() {
        assert_eq!(
            auth_version_at(V2_1_ACTIVATION_HEIGHT - 1),
            OwnerAuthorizationVersion::V3
        );
        assert_eq!(
            auth_version_at(V2_1_ACTIVATION_HEIGHT),
            OwnerAuthorizationVersion::V4
        );
    }

    #[test]
    fn v2_1_constant_matches_vendored_noid_chain_source() {
        let src = include_str!("../../../vendor/parano1d/noid_chain/src/consensus/params.rs");
        assert!(
            src.contains("MAINNET_V2_1_ACTIVATION_HEIGHT: Option<u64> = Some(279_370)"),
            "vendored Parano1d MAINNET_V2_1_ACTIVATION_HEIGHT changed!"
        );
    }

    #[test]
    fn consensus_enforces_budget_reserve_and_cold_recovery_with_real_gkr_proof() {
        use noid_tx::TxInput;

        let hot_raw = [0x11u8; 32];
        let cold_raw = [0x22u8; 32];
        let attacker = addr([0x99u8; 32]);
        let vendor = addr([0x33u8; 32]);
        let params = MmVaultParams {
            spending_key: addr(hot_raw),
            recovery_key: addr(cold_raw),
            payout_recipient: None,
            start_height: 300_000,
            period_blocks: 288,
            budget_micronoid: 50_000_000,      // 50 NOID / period
            max_payout_micronoid: 50_000_000,
            min_retained_micronoid: 10_000_000, // 10 NOID mandatory reserve
            recover_at: 301_000,
            max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        };
        let (compiled, _) = audit_vault_before_deposit(&params, false).expect("valid vault");
        let opening = compiled.opening().clone();

        let input = TxInput {
            slot_index: 1,
            creation_id: 1,
            amount: 5_000_000_000, // 5,000 NOID funded
        };
        let epoch_anchor = [0x55u8; 32];
        let fee = MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;

        // 1. Prompt injection: try draining 4,000 NOID (> 50 NOID period cap) -> L1 REJECTS.
        let mut hot_attempt = hot_raw;
        let drain = prove_continuing_spend(
            &opening,
            input,
            2,
            3,
            attacker,
            4_000_000_000,
            fee,
            epoch_anchor,
            300_010,
            &mut hot_attempt,
            2,
        );
        assert!(drain.is_err(), "L1 consensus must reject spend above period budget");
        assert_eq!(hot_attempt, [0u8; 32], "caller secret must be wiped even on error");

        // 2. Legitimate spend within cap: 20 NOID to vendor -> succeeds, verifies, updates state.
        let mut hot_ok = hot_raw;
        let proven = prove_continuing_spend(
            &opening,
            input,
            2,
            3,
            vendor,
            20_000_000,
            fee,
            epoch_anchor,
            300_010,
            &mut hot_ok,
            2,
        )
        .expect("within-budget continuing spend must prove");
        assert_eq!(hot_ok, [0u8; 32], "caller secret must be wiped in-place");
        verify_mm_vault_call(&proven.page, &opening, 300_010, &proven.bundle)
            .expect("V4 GKR proof must verify");
        let [rem_budget, next_reset] = state_counters(&proven.successor);
        assert_eq!(rem_budget, 50_000_000 - 20_000_000 - fee);
        assert_eq!(next_reset, 300_000 + 288);

        // 3. Cold recovery before recover_at -> L1 REJECTS.
        let mut cold_early = cold_raw;
        assert!(
            prove_recovery_close(
                &proven.successor,
                proven.next_input,
                0,
                fee,
                epoch_anchor,
                300_999,
                &mut cold_early,
            )
            .is_err(),
            "recovery before recover_at must be rejected"
        );
        assert_eq!(cold_early, [0u8; 32]);

        // 4. Cold recovery at recover_at -> sweeps full remaining balance back to cold storage.
        let mut cold_ok = cold_raw;
        let rec = prove_recovery_close(
            &proven.successor,
            proven.next_input,
            0,
            fee,
            epoch_anchor,
            301_000,
            &mut cold_ok,
        )
        .expect("recovery at recover_at must prove");
        assert_eq!(cold_ok, [0u8; 32]);
        verify_mm_vault_call(&rec.page, &proven.successor, 301_000, &rec.bundle)
            .expect("V4 recovery GKR proof must verify");
        assert_eq!(rec.page.body.outputs[0].owner, addr(cold_raw));
        assert_eq!(rec.swept_amount, proven.next_input.amount - fee);
        assert_eq!(rec.page.body.outputs[0].amount, rec.swept_amount);
        assert!(rec.page.body.outputs[1..].iter().all(|o| o.amount == 0));
    }
}
