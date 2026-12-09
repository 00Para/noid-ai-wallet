//! Parano1d L1 AI Agent Escrow (`refundable_payment`) & Consensus Subscriptions (`recurring_payment`).
//!
//! Both contracts are native Parano1d L1 consensus templates with post-quantum `noid_gkr` V3/V4
//! authorization and zero admin keys:
//! - **Escrow (`refundable_payment`)**: Payee claims `balance - fee` before `expiry_height`;
//!   Payer reclaims 100% (`balance - fee`) at/after `expiry_height` if service is not delivered.
//! - **Subscription (`recurring_payment`)**: Provider pulls exact `payment` once every `period_blocks`
//!   (can NEVER overcharge or double-bill); Payer sweeps remaining funds at/after `recover_at`.

use std::sync::atomic::{compiler_fence, Ordering};

use noid_gkr::wallet_authorization::{
    prove_experimental_object_authorization_for_version,
    verify_experimental_object_authorization_for_version, OwnerAuthWitness,
    WalletAuthorizationBundle,
};
use noid_poseidon2b::primitives::{Address, SpendSecret};
use noid_tx::experimental_object::applications::{
    recurring_payment, refundable_payment, RecurringPayment,
};
use noid_tx::experimental_object::integer_program::{pack_state, unpack_state, Instruction};
use noid_tx::experimental_object::{policy, ObjectOpening, OPENING_BYTES};
use noid_tx::{TxInput, TxOutput, TxPage};
use serde::{Deserialize, Serialize};

use crate::{
    auth_version_at, MIN_CLOSE_FEE, MIN_CONTINUING_PAYMENT_FEE_BASE,
    MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
};

pub const ESCROW_KIND: &str = "refundable_payment";
pub const SUBSCRIPTION_KIND: &str = "recurring_payment";
/// Hard sanity ceiling on contract max_fee (10 NOID) to prevent fee-griefing misconfigurations.
pub const MAX_CONTRACT_FEE_CAP: u64 = 10_000_000;
const ZERO_ADDRESS: Address = Address([0u8; 32]);

fn wipe_bytes(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

struct WipedSecret([u8; 32]);

impl WipedSecret {
    fn take(src: &mut [u8; 32]) -> Self {
        let copy = *src;
        wipe_bytes(src);
        Self(copy)
    }
}

impl Drop for WipedSecret {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

// =========================================================================================
// 1. AI AGENT ESCROW (`refundable_payment`)
// =========================================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowParams {
    pub payer: Address,
    pub payee: Address,
    pub expiry_height: u64,
    pub max_fee_micronoid: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowSanityReport {
    pub ok: bool,
    pub distinct_parties_ok: bool,
    pub fee_floor_ok: bool,
    pub peak_occupancy_fee_ok: bool,
    pub expiry_height: u64,
    pub opening_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct CompiledEscrow {
    opening: ObjectOpening,
    opening_bytes: [u8; OPENING_BYTES],
    root_address: Address,
}

impl CompiledEscrow {
    pub fn opening(&self) -> &ObjectOpening {
        &self.opening
    }
    pub fn opening_bytes(&self) -> &[u8; OPENING_BYTES] {
        &self.opening_bytes
    }
    pub fn root_address(&self) -> Address {
        self.root_address
    }
}

pub fn check_escrow_params(p: &EscrowParams) -> Result<(), String> {
    if p.payer == ZERO_ADDRESS || p.payee == ZERO_ADDRESS {
        return Err("escrow payer and payee must be non-zero addresses".to_string());
    }
    if p.payer == p.payee {
        return Err("escrow payer and payee must be distinct addresses".to_string());
    }
    if p.expiry_height == 0 || p.expiry_height == u64::MAX {
        return Err("escrow expiry_height must be in 1..u64::MAX".to_string());
    }
    if p.max_fee_micronoid < MIN_CLOSE_FEE || p.max_fee_micronoid > MAX_CONTRACT_FEE_CAP {
        return Err(format!(
            "escrow max_fee_micronoid ({}) outside allowed range [{MIN_CLOSE_FEE}, {MAX_CONTRACT_FEE_CAP}]",
            p.max_fee_micronoid
        ));
    }
    Ok(())
}

pub fn check_escrow_opening(opening: &ObjectOpening) -> Result<(), String> {
    opening
        .validate()
        .map_err(|e| format!("escrow opening validation failed: {e:?}"))?;
    if opening.claim_authority == ZERO_ADDRESS
        || opening.recovery_authority == ZERO_ADDRESS
        || opening.claim_authority == opening.recovery_authority
        || opening.deadline == 0
        || opening.deadline == u64::MAX
        || opening.rules.max_fee < MIN_CLOSE_FEE
        || opening.rules.max_fee > MAX_CONTRACT_FEE_CAP
    {
        return Err("opening is not a valid canonical refundable_payment escrow".to_string());
    }
    let expected = refundable_payment(
        opening.recovery_authority,
        opening.claim_authority,
        opening.deadline,
        opening.rules.max_fee,
    );
    if opening != &expected {
        return Err("opening does not match canonical refundable_payment escrow template".to_string());
    }
    Ok(())
}

pub fn build_escrow(
    params: &EscrowParams,
    allow_low_occupancy_fee: bool,
) -> Result<(CompiledEscrow, EscrowSanityReport), String> {
    check_escrow_params(params)?;
    let peak_ok = params.max_fee_micronoid >= MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
    if !peak_ok && !allow_low_occupancy_fee {
        return Err(format!(
            "escrow max_fee_micronoid ({}) below 8x peak occupancy floor ({})",
            params.max_fee_micronoid, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
        ));
    }
    let opening = refundable_payment(
        params.payer,
        params.payee,
        params.expiry_height,
        params.max_fee_micronoid,
    );
    check_escrow_opening(&opening)?;
    let bytes = opening
        .to_bytes()
        .map_err(|e| format!("encode escrow opening: {e:?}"))?;
    let root = opening.root();

    Ok((
        CompiledEscrow {
            opening,
            opening_bytes: bytes,
            root_address: root,
        },
        EscrowSanityReport {
            ok: true,
            distinct_parties_ok: true,
            fee_floor_ok: true,
            peak_occupancy_fee_ok: peak_ok,
            expiry_height: params.expiry_height,
            opening_bytes: bytes.len(),
        },
    ))
}

#[derive(Clone, Debug)]
pub struct ProvenTerminalCall {
    pub page: TxPage,
    pub bundle: WalletAuthorizationBundle,
    pub swept_amount: u64,
}

/// Payee collects escrowed funds before `expiry_height` (`CLAIM_CLOSE`). Wipes `payee_secret` in-place.
pub fn prove_escrow_claim(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    payee_secret: &mut [u8; 32],
) -> Result<ProvenTerminalCall, String> {
    let secret = WipedSecret::take(payee_secret);
    check_escrow_opening(opening)?;
    if height >= opening.deadline {
        return Err(format!(
            "escrow expired at block {} (payee claim window closed)",
            opening.deadline
        ));
    }
    prove_terminal_common(opening, input, output_slot, fee, epoch_anchor, height, &secret)
}

/// Payer reclaims expired escrowed funds at/after `expiry_height` (`RECOVERY_CLOSE`). Wipes `payer_secret` in-place.
pub fn prove_escrow_refund(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    payer_secret: &mut [u8; 32],
) -> Result<ProvenTerminalCall, String> {
    let secret = WipedSecret::take(payer_secret);
    check_escrow_opening(opening)?;
    if height < opening.deadline {
        return Err(format!(
            "escrow refund locked until block {} ({} blocks remaining)",
            opening.deadline,
            opening.deadline - height
        ));
    }
    prove_terminal_common(opening, input, output_slot, fee, epoch_anchor, height, &secret)
}

fn prove_terminal_common(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    secret: &WipedSecret,
) -> Result<ProvenTerminalCall, String> {
    if fee < MIN_CLOSE_FEE || fee > opening.rules.max_fee {
        return Err(format!(
            "fee {fee} outside allowed range [{MIN_CLOSE_FEE}, {}]",
            opening.rules.max_fee
        ));
    }
    if input.amount <= fee {
        return Err("contract balance too small to cover close fee".to_string());
    }
    let page = opening
        .build_call(input, output_slot, fee, epoch_anchor, height, true)
        .map_err(|e| format!("build terminal call page: {e:?}"))?;
    let checked = opening
        .check_call(&page, height)
        .map_err(|e| format!("consensus check_call failed: {e:?}"))?;
    if !checked.terminal {
        return Err("expected terminal close transition".to_string());
    }
    let version = auth_version_at(height);
    let witness = OwnerAuthWitness::new(SpendSecret::from_bytes(secret.0));
    let bundle = prove_experimental_object_authorization_for_version(
        &page, opening, height, witness, version,
    )
    .map_err(|e| format!("prove GKR authorization failed: {e:?}"))?;
    verify_experimental_object_authorization_for_version(&page, opening, height, &bundle, version)
        .map_err(|e| format!("verify GKR authorization failed: {e:?}"))?;
    Ok(ProvenTerminalCall {
        page,
        bundle,
        swept_amount: input.amount - fee,
    })
}

// =========================================================================================
// 2. CONSENSUS SUBSCRIPTIONS (`recurring_payment`)
// =========================================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionParams {
    pub payer: Address,
    pub payee: Address,
    pub first_due_height: u64,
    pub period_blocks: u64,
    pub payment_micronoid: u64,
    pub recover_at: u64,
    pub max_fee_micronoid: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionSanityReport {
    pub ok: bool,
    pub distinct_parties_ok: bool,
    pub fee_floor_ok: bool,
    pub peak_occupancy_fee_ok: bool,
    pub payment_micronoid: u64,
    pub period_blocks: u64,
    pub max_periods_estimate: u64,
    pub opening_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct CompiledSubscription {
    opening: ObjectOpening,
    opening_bytes: [u8; OPENING_BYTES],
    root_address: Address,
}

impl CompiledSubscription {
    pub fn opening(&self) -> &ObjectOpening {
        &self.opening
    }
    pub fn opening_bytes(&self) -> &[u8; OPENING_BYTES] {
        &self.opening_bytes
    }
    pub fn root_address(&self) -> Address {
        self.root_address
    }
}

/// Extract `[claims_paid_count, next_due_height]` from a `recurring_payment` opening state.
pub fn subscription_counters(opening: &ObjectOpening) -> [u64; 2] {
    unpack_state(opening.state)
}

pub fn check_subscription_params(p: &SubscriptionParams) -> Result<(), String> {
    if p.payer == ZERO_ADDRESS || p.payee == ZERO_ADDRESS {
        return Err("subscription payer and payee must be non-zero".to_string());
    }
    if p.payer == p.payee {
        return Err("subscription payer and payee must be distinct".to_string());
    }
    if p.period_blocks == 0 {
        return Err("subscription period_blocks must be > 0".to_string());
    }
    if p.payment_micronoid == 0 {
        return Err("subscription payment_micronoid must be > 0".to_string());
    }
    if p.recover_at == u64::MAX || p.first_due_height >= p.recover_at {
        return Err("subscription first_due_height must be < recover_at < u64::MAX".to_string());
    }
    if p.max_fee_micronoid < MIN_CONTINUING_PAYMENT_FEE_BASE
        || p.max_fee_micronoid > MAX_CONTRACT_FEE_CAP
    {
        return Err(format!(
            "subscription max_fee_micronoid ({}) outside [{MIN_CONTINUING_PAYMENT_FEE_BASE}, {MAX_CONTRACT_FEE_CAP}]",
            p.max_fee_micronoid
        ));
    }
    Ok(())
}

pub fn check_subscription_opening(opening: &ObjectOpening) -> Result<(), String> {
    opening
        .validate()
        .map_err(|e| format!("subscription opening validation failed: {e:?}"))?;
    if opening.rules.modes != (policy::CLAIM_CONTINUE | policy::RECOVERY_CLOSE) {
        return Err("subscription opening must allow CLAIM_CONTINUE | RECOVERY_CLOSE only".to_string());
    }
    if opening.claim_authority == ZERO_ADDRESS
        || opening.recovery_authority == ZERO_ADDRESS
        || opening.claim_authority == opening.recovery_authority
        || opening.claim_recipient != opening.claim_authority
        || opening.recovery_recipient != opening.recovery_authority
    {
        return Err("subscription opening authorities/recipients invalid".to_string());
    }
    if opening.deadline == 0 || opening.deadline == u64::MAX {
        return Err("subscription opening deadline must be in 1..u64::MAX".to_string());
    }
    if opening.rules.max_payout == 0
        || opening.rules.max_fee < MIN_CONTINUING_PAYMENT_FEE_BASE
        || opening.rules.max_fee > MAX_CONTRACT_FEE_CAP
        || opening.rules.min_retained < opening.rules.max_fee
    {
        return Err("subscription opening payout/fee/reserve bounds invalid".to_string());
    }
    // Verify canonical recurring_payment program bytes by decoding instruction[3].immediate (period_blocks)
    let inst3 = Instruction::from_fields(opening.program[3])
        .ok_or_else(|| "subscription opening instruction[3] failed decode".to_string())?;
    let period_blocks = inst3.immediate;
    if period_blocks == 0 {
        return Err("subscription opening program has zero period_blocks".to_string());
    }
    let canonical = recurring_payment(
        opening.recovery_authority,
        opening.claim_authority,
        RecurringPayment {
            first_due_height: 0,
            period_blocks,
            payment: opening.rules.max_payout,
            recover_at: opening.deadline,
            max_fee: opening.rules.max_fee,
        },
    )
    .map_err(|e| format!("subscription canonical template reconstruction failed: {e}"))?;
    if opening.program != canonical.program || opening.rules != canonical.rules {
        return Err("subscription opening program or rules do not match canonical recurring_payment".to_string());
    }
    Ok(())
}

/// Deterministically derive the successor `ObjectOpening` after a provider pull mined at `pull_height`.
/// Used by the payer to resync local subscription state when the provider pulls independently on L1.
pub fn derive_subscription_successor(
    opening: &ObjectOpening,
    pull_height: u64,
    period_blocks: u64,
) -> Result<ObjectOpening, String> {
    check_subscription_opening(opening)?;
    let inst3 = Instruction::from_fields(opening.program[3])
        .ok_or_else(|| "subscription opening instruction[3] failed decode".to_string())?;
    if period_blocks == 0 || inst3.immediate != period_blocks {
        return Err("period_blocks mismatch with canonical subscription program".to_string());
    }
    let [claims_paid, next_due] = subscription_counters(opening);
    if pull_height < next_due || pull_height >= opening.deadline {
        return Err(format!(
            "pull_height {pull_height} outside valid pull window [{next_due}, {})",
            opening.deadline
        ));
    }
    let next_claims = claims_paid
        .checked_add(1)
        .ok_or_else(|| "claims_paid overflow".to_string())?;
    let next_due_after = pull_height
        .checked_add(period_blocks)
        .ok_or_else(|| "next_due_height overflow".to_string())?;
    let succ = opening.successor(pack_state([next_claims, next_due_after]));
    check_subscription_opening(&succ)?;
    Ok(succ)
}

pub fn build_subscription(
    params: &SubscriptionParams,
    allow_low_occupancy_fee: bool,
) -> Result<(CompiledSubscription, SubscriptionSanityReport), String> {
    check_subscription_params(params)?;
    let peak_ok = params.max_fee_micronoid >= MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
    if !peak_ok && !allow_low_occupancy_fee {
        return Err(format!(
            "subscription max_fee_micronoid ({}) below 8x peak occupancy floor ({})",
            params.max_fee_micronoid, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
        ));
    }
    let opening = recurring_payment(
        params.payer,
        params.payee,
        RecurringPayment {
            first_due_height: params.first_due_height,
            period_blocks: params.period_blocks,
            payment: params.payment_micronoid,
            recover_at: params.recover_at,
            max_fee: params.max_fee_micronoid,
        },
    )
    .map_err(|e| format!("compile recurring_payment failed: {e}"))?;
    check_subscription_opening(&opening)?;
    let bytes = opening
        .to_bytes()
        .map_err(|e| format!("encode subscription opening: {e:?}"))?;
    let root = opening.root();
    let span = params.recover_at.saturating_sub(params.first_due_height);
    let max_periods_estimate = span.div_ceil(params.period_blocks);

    Ok((
        CompiledSubscription {
            opening,
            opening_bytes: bytes,
            root_address: root,
        },
        SubscriptionSanityReport {
            ok: true,
            distinct_parties_ok: true,
            fee_floor_ok: true,
            peak_occupancy_fee_ok: peak_ok,
            payment_micronoid: params.payment_micronoid,
            period_blocks: params.period_blocks,
            max_periods_estimate,
            opening_bytes: bytes.len(),
        },
    ))
}

#[derive(Clone, Debug)]
pub struct ProvenSubscriptionPull {
    pub page: TxPage,
    pub bundle: WalletAuthorizationBundle,
    pub successor: ObjectOpening,
    pub next_input: TxInput,
    pub claims_paid: u64,
    pub next_due_height: u64,
}

/// Provider pulls ONE exact fixed subscription payment when `height >= next_due_height`.
/// Consensus rejects overcharging, undercharging, or pulling early! Wipes `payee_secret` in-place.
#[allow(clippy::too_many_arguments)]
pub fn prove_subscription_pull(
    opening: &ObjectOpening,
    input: TxInput,
    successor_slot: u32,
    payout_slot: u32,
    payment_micronoid: u64,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    payee_secret: &mut [u8; 32],
    next_creation_id: u64,
) -> Result<ProvenSubscriptionPull, String> {
    let secret = WipedSecret::take(payee_secret);
    check_subscription_opening(opening)?;
    let [_claims, next_due] = subscription_counters(opening);
    if height < next_due {
        return Err(format!(
            "subscription payment not due until block {next_due} ({} blocks remaining)",
            next_due - height
        ));
    }
    if height >= opening.deadline {
        return Err("subscription expired (provider pull window closed)".to_string());
    }
    if fee < MIN_CONTINUING_PAYMENT_FEE_BASE || fee > opening.rules.max_fee {
        return Err(format!(
            "subscription pull fee {fee} outside [{MIN_CONTINUING_PAYMENT_FEE_BASE}, {}]",
            opening.rules.max_fee
        ));
    }
    let page = opening
        .build_payment(
            input,
            successor_slot,
            fee,
            epoch_anchor,
            height,
            TxOutput {
                slot_index: payout_slot,
                owner: opening.claim_recipient,
                amount: payment_micronoid,
            },
        )
        .map_err(|e| format!("build subscription pull page: {e:?}"))?;
    let checked = opening
        .check_call(&page, height)
        .map_err(|e| format!("subscription consensus check_call rejected pull: {e:?}"))?;
    if checked.terminal {
        return Err("subscription pull must be continuing, not terminal".to_string());
    }
    let successor = opening.successor(checked.next);
    let version = auth_version_at(height);
    let witness = OwnerAuthWitness::new(SpendSecret::from_bytes(secret.0));
    let bundle = prove_experimental_object_authorization_for_version(
        &page, opening, height, witness, version,
    )
    .map_err(|e| format!("prove subscription pull GKR failed: {e:?}"))?;
    verify_experimental_object_authorization_for_version(&page, opening, height, &bundle, version)
        .map_err(|e| format!("verify subscription pull GKR failed: {e:?}"))?;
    let [claims_paid, next_due_height] = subscription_counters(&successor);
    let next_input = TxInput {
        slot_index: successor_slot,
        creation_id: next_creation_id,
        amount: page.body.outputs[0].amount,
    };
    Ok(ProvenSubscriptionPull {
        page,
        bundle,
        successor,
        next_input,
        claims_paid,
        next_due_height,
    })
}

/// Payer closes expired subscription at/after `recover_at`, sweeping unused remainder back to `payer`.
pub fn prove_subscription_cancel(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    payer_secret: &mut [u8; 32],
) -> Result<ProvenTerminalCall, String> {
    let secret = WipedSecret::take(payer_secret);
    check_subscription_opening(opening)?;
    if height < opening.deadline {
        return Err(format!(
            "subscription recovery locked until block {} ({} blocks remaining)",
            opening.deadline,
            opening.deadline - height
        ));
    }
    prove_terminal_common(opening, input, output_slot, fee, epoch_anchor, height, &secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr;

    #[test]
    fn escrow_enforces_payee_before_expiry_and_payer_refund_at_expiry() {
        let payer_raw = [0x11u8; 32];
        let payee_raw = [0x22u8; 32];
        let (compiled, rep) = build_escrow(
            &EscrowParams {
                payer: addr(payer_raw),
                payee: addr(payee_raw),
                expiry_height: 300_500,
                max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
            },
            false,
        )
        .expect("valid escrow");
        assert!(rep.ok);
        assert_eq!(rep.opening_bytes, 699);

        let input = TxInput {
            slot_index: 1,
            creation_id: 1,
            amount: 15_000_000,
        };
        let fee = MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
        let anchor = [0x33u8; 32];

        // Payer cannot refund early
        let mut p_early = payer_raw;
        assert!(prove_escrow_refund(compiled.opening(), input, 2, fee, anchor, 300_499, &mut p_early).is_err());
        assert_eq!(p_early, [0u8; 32]);

        // Payee CAN claim before expiry
        let mut payee_ok = payee_raw;
        let claimed = prove_escrow_claim(compiled.opening(), input, 2, fee, anchor, 300_100, &mut payee_ok)
            .expect("payee claim before expiry");
        assert_eq!(payee_ok, [0u8; 32]);
        assert_eq!(claimed.swept_amount, 15_000_000 - fee);
        assert_eq!(claimed.page.body.outputs[0].owner, addr(payee_raw));

        // Payee CANNOT claim at expiry
        let mut payee_late = payee_raw;
        assert!(prove_escrow_claim(compiled.opening(), input, 2, fee, anchor, 300_500, &mut payee_late).is_err());

        // Payer CAN refund 100% minus fee at expiry
        let mut payer_ok = payer_raw;
        let refunded = prove_escrow_refund(compiled.opening(), input, 2, fee, anchor, 300_500, &mut payer_ok)
            .expect("payer refund at expiry");
        assert_eq!(payer_ok, [0u8; 32]);
        assert_eq!(refunded.swept_amount, 15_000_000 - fee);
        assert_eq!(refunded.page.body.outputs[0].owner, addr(payer_raw));
    }

    #[test]
    fn subscription_blocks_overcharge_and_double_bill_then_allows_payer_sweep() {
        let payer_raw = [0x44u8; 32];
        let provider_raw = [0x55u8; 32];
        let (compiled, rep) = build_subscription(
            &SubscriptionParams {
                payer: addr(payer_raw),
                payee: addr(provider_raw),
                first_due_height: 300_100,
                period_blocks: 288,
                payment_micronoid: 5_000_000, // 5 NOID per period
                recover_at: 301_000,
                max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
            },
            false,
        )
        .expect("valid subscription");
        assert!(rep.ok);
        assert_eq!(rep.opening_bytes, 699);

        let input = TxInput {
            slot_index: 1,
            creation_id: 1,
            amount: 20_000_000, // prepaid for ~3-4 periods
        };
        let fee = MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
        let anchor = [0x66u8; 32];

        // Overcharge attempt (6 NOID instead of 5 NOID) -> L1 REJECTS!
        let mut prov_over = provider_raw;
        assert!(
            prove_subscription_pull(
                compiled.opening(),
                input,
                2,
                3,
                6_000_000,
                fee,
                anchor,
                300_100,
                &mut prov_over,
                2,
            )
            .is_err()
        );
        assert_eq!(prov_over, [0u8; 32]);

        // Exact 5 NOID pull at due height -> succeeds & schedules next due = 300_100 + 288!
        let mut prov_ok = provider_raw;
        let pull1 = prove_subscription_pull(
            compiled.opening(),
            input,
            2,
            3,
            5_000_000,
            fee,
            anchor,
            300_100,
            &mut prov_ok,
            2,
        )
        .expect("exact pull at due height");
        assert_eq!(prov_ok, [0u8; 32]);
        assert_eq!(pull1.claims_paid, 1);
        assert_eq!(pull1.next_due_height, 300_388);

        // Double-bill attempt 10 blocks later (300_110 < 300_388) -> L1 REJECTS!
        let mut prov_dbl = provider_raw;
        assert!(
            prove_subscription_pull(
                &pull1.successor,
                pull1.next_input,
                4,
                5,
                5_000_000,
                fee,
                anchor,
                300_110,
                &mut prov_dbl,
                3,
            )
            .is_err()
        );

        // Payer sweeps unused remainder at recover_at (301_000) -> succeeds!
        let mut payer_ok = payer_raw;
        let swept = prove_subscription_cancel(
            &pull1.successor,
            pull1.next_input,
            6,
            fee,
            anchor,
            301_000,
            &mut payer_ok,
        )
        .expect("payer cancel sweep at maturity");
        assert_eq!(payer_ok, [0u8; 32]);
        assert_eq!(swept.swept_amount, pull1.next_input.amount - fee);
        assert_eq!(swept.page.body.outputs[0].owner, addr(payer_raw));
    }
}
