//! Capped Automated Market-Maker Vault (`period_budget_wallet`).
//!
//! Wraps Parano1d's native `period_budget_wallet` contract template
//! (`noid_tx::experimental_object::applications::period_budget_wallet`) with a
//! fail-closed parameter guard, exact `paranoid_createObject` RPC JSON emission,
//! and real `noid_gkr` height-aware (V3/V4 via [`crate::auth_version_at`])
//! prove/verify helpers for continuing spends and cold recovery closes.
//!
//! Security model:
//! - Hot `spending_key` can only execute continuing calls (`CLAIM_CONTINUE`) for
//!   `start_height <= height < recover_at`, bounded by:
//!     * per-period fee-inclusive budget (`budget_micronoid`), reset when
//!       `height >= next_boundary` with `next_boundary = call_height + period_blocks`
//!     * per-call payout ceiling (`max_payout_micronoid <= budget_micronoid`, excluding fee;
//!       note effective single-call payout is further limited to `budget_micronoid - fee`)
//!     * per-call fee ceiling (`max_fee_micronoid >= MIN_CONTINUING_PAYMENT_FEE_BASE`)
//!     * minimum retained reserve (`min_retained_micronoid > max_fee_micronoid` so recovery
//!       always leaves a non-zero UTXO output)
//!     * optional fixed `payout_recipient` (`None` sets `ANY_PAYOUT_RECIPIENT` so the
//!       hot MM key can fund fresh per-swap HTLC contract root addresses)
//!
//!   The hot key can never close the vault (`CLAIM_CLOSE` is unset).
//! - Cold `recovery_key` cannot spend before `recover_at`, and at/after `recover_at`
//!   can execute a terminal close (`RECOVERY_CLOSE`) sweeping the full remaining
//!   balance minus fee to `recovery_key`, bypassing budget, payout, and reserve rules.

use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

use noid_gkr::wallet_authorization::{
    prove_experimental_object_authorization_for_version,
    verify_experimental_object_authorization_for_version, OwnerAuthWitness,
    ProveAuthorizationError, VerifyAuthorizationError, WalletAuthorizationBundle,
};
use noid_poseidon2b::primitives::{Address, SpendSecret};
use noid_tx::experimental_object::applications::{period_budget_wallet, PeriodBudget};
use noid_tx::experimental_object::integer_program::{unpack_state, Instruction, Opcode};
use noid_tx::experimental_object::{
    policy, CheckedTransition, ObjectError, ObjectOpening, OPENING_BYTES,
};
use noid_tx::{TxInput, TxOutput, TxPage};

use crate::{auth_version_at, hex, MIN_CLOSE_FEE};

/// Canonical `kind` discriminator for `paranoid_createObject`.
pub const MM_VAULT_KIND: &str = "period_budget_wallet";

/// Fixed byte length of a serialized `ObjectOpening` (`NOIDOBJ3`, ABI v3).
pub const MM_VAULT_OPENING_BYTES: usize = OPENING_BYTES;

/// Mainnet base minimum fee for a 1-in/2-out continuing payment at 1x state-growth
/// occupancy: `5_000 + 100*1 + 700*2 + 2_500 = 9_000` μNOID.
///
/// Enforced as the hard floor for `max_fee_micronoid` and continuing payment calls so
/// 1-in/2-out continuing swap funding calls can never be permanently stranded below
/// consensus/mempool minimums.
pub const MIN_CONTINUING_PAYMENT_FEE_BASE: u64 = 5_000 + 100 + 700 * 2 + 2_500;

/// Mainnet minimum fee for a 1-in/2-out continuing payment at maximum (8x) state-growth
/// occupancy: `5_000 + 100*1 + 700*2 + 2_500*8 = 26_500` μNOID.
///
/// Production MM vaults should configure `max_fee_micronoid` at or above this figure so
/// continuing calls remain relayable even during peak state-occupancy fee multipliers.
pub const MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY: u64 = 5_000 + 100 + 700 * 2 + 2_500 * 8;

const ZERO_ADDRESS: Address = Address([0u8; 32]);

/// Exact set of keys accepted by `ObjectDefinition::PeriodBudgetWallet`
/// (`#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]`).
const ALLOWED_RPC_KEYS: [&str; 11] = [
    "kind",
    "spending_key",
    "recovery_key",
    "payout_recipient",
    "start_height",
    "period_blocks",
    "budget_micronoid",
    "recover_at",
    "max_fee_micronoid",
    "max_payout_micronoid",
    "min_retained_micronoid",
];

/// Stack-allocated 32-byte secret scrubbed via volatile writes on drop (no external crate needed).
struct WipedSecret([u8; 32]);

impl WipedSecret {
    fn take(src: &mut [u8; 32]) -> Self {
        let copy = *src;
        wipe_bytes(src);
        Self(copy)
    }

    fn witness(&self) -> OwnerAuthWitness {
        OwnerAuthWitness::new(SpendSecret::from_bytes(self.0))
    }
}

impl Drop for WipedSecret {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

fn wipe_bytes(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Parameters for a capped automated market-maker vault (`period_budget_wallet`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmVaultParams {
    /// Hot automated market-maker spending key.
    pub spending_key: Address,
    /// Cold owner recovery key (sweeps remainder at/after `recover_at`).
    pub recovery_key: Address,
    /// Optional fixed payout destination (`None` allows flexible continuing swap funding).
    pub payout_recipient: Option<Address>,
    /// First block height at which the hot key may spend.
    pub start_height: u64,
    /// Window duration in blocks (positive).
    pub period_blocks: u64,
    /// Per-period fee-inclusive spend cap in μNOID.
    pub budget_micronoid: u64,
    /// Per-call payout cap (excluding fee) in μNOID. Must be `1..=budget_micronoid`.
    pub max_payout_micronoid: u64,
    /// Minimum reserve retained in the vault after every continuing call in μNOID.
    /// Must be strictly greater than `max_fee_micronoid` so recovery leaves >= 1 μNOID.
    pub min_retained_micronoid: u64,
    /// Block height from which the cold recovery key can close and sweep the vault.
    pub recover_at: u64,
    /// Per-call fee cap in μNOID (applies to both continuing calls and recovery close).
    /// Must be `>= MIN_CONTINUING_PAYMENT_FEE_BASE` (9,000 μNOID).
    pub max_fee_micronoid: u64,
}

impl MmVaultParams {
    /// Emit the exact JSON definition accepted by `paranoid_createObject`.
    pub fn rpc_definition_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": MM_VAULT_KIND,
            "spending_key": self.spending_key.to_bech32(),
            "recovery_key": self.recovery_key.to_bech32(),
            "payout_recipient": self.payout_recipient.map(|addr| addr.to_bech32()),
            "start_height": self.start_height,
            "period_blocks": self.period_blocks,
            "budget_micronoid": self.budget_micronoid,
            "recover_at": self.recover_at,
            "max_fee_micronoid": self.max_fee_micronoid,
            "max_payout_micronoid": self.max_payout_micronoid,
            "min_retained_micronoid": self.min_retained_micronoid,
        })
    }

    /// Fail-closed parser for a `paranoid_createObject` `period_budget_wallet` JSON object.
    ///
    /// Rejects unknown fields (mirroring `noid_rpc`'s `deny_unknown_fields`), wrong `kind`,
    /// malformed addresses, non-u64 numeric fields, and any parameter rejected by
    /// [`check_mm_vault_params`].
    pub fn from_rpc_json(value: &serde_json::Value) -> Result<Self, MmVaultGuardError> {
        let obj = value
            .as_object()
            .ok_or_else(|| MmVaultGuardError::BadParams("definition must be a JSON object".into()))?;

        for key in obj.keys() {
            if !ALLOWED_RPC_KEYS.contains(&key.as_str()) {
                return Err(MmVaultGuardError::BadParams(format!(
                    "unknown field `{key}`"
                )));
            }
        }

        match obj.get("kind").and_then(|v| v.as_str()) {
            Some(MM_VAULT_KIND) => {}
            Some(other) => {
                return Err(MmVaultGuardError::BadParams(format!(
                    "expected `kind` == `{MM_VAULT_KIND}`, got `{other}`"
                )));
            }
            None => {
                return Err(MmVaultGuardError::BadParams(
                    "missing string field `kind`".into(),
                ));
            }
        }

        let parse_addr = |key: &str| -> Result<Address, MmVaultGuardError> {
            let text = obj.get(key).and_then(|v| v.as_str()).ok_or_else(|| {
                MmVaultGuardError::BadParams(format!("missing string field `{key}`"))
            })?;
            Address::parse(text).map_err(|e| {
                MmVaultGuardError::BadParams(format!("`{key}` is not a valid address: {e}"))
            })
        };

        let parse_u64 = |key: &str| -> Result<u64, MmVaultGuardError> {
            match obj.get(key) {
                Some(serde_json::Value::Number(n)) => n.as_u64().ok_or_else(|| {
                    MmVaultGuardError::BadParams(format!("`{key}` must be an unsigned u64 integer"))
                }),
                Some(_) => Err(MmVaultGuardError::BadParams(format!(
                    "`{key}` must be a JSON u64 integer"
                ))),
                None => Err(MmVaultGuardError::BadParams(format!(
                    "missing u64 field `{key}`"
                ))),
            }
        };

        let payout_recipient = match obj.get("payout_recipient") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => {
                let addr = Address::parse(s).map_err(|e| {
                    MmVaultGuardError::BadParams(format!(
                        "`payout_recipient` is not a valid address: {e}"
                    ))
                })?;
                Some(addr)
            }
            Some(_) => {
                return Err(MmVaultGuardError::BadParams(
                    "`payout_recipient` must be null or a canonical bech32m address string".into(),
                ));
            }
        };

        let params = Self {
            spending_key: parse_addr("spending_key")?,
            recovery_key: parse_addr("recovery_key")?,
            payout_recipient,
            start_height: parse_u64("start_height")?,
            period_blocks: parse_u64("period_blocks")?,
            budget_micronoid: parse_u64("budget_micronoid")?,
            max_payout_micronoid: parse_u64("max_payout_micronoid")?,
            min_retained_micronoid: parse_u64("min_retained_micronoid")?,
            recover_at: parse_u64("recover_at")?,
            max_fee_micronoid: parse_u64("max_fee_micronoid")?,
        };
        check_mm_vault_params(&params)?;
        Ok(params)
    }
}

/// Fail-closed guard errors for [`MmVaultParams`] and compiled MM vault openings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmVaultGuardError {
    /// One of `spending_key`, `recovery_key`, or fixed `payout_recipient` is the all-zero address.
    ZeroAddress(&'static str),
    /// `spending_key == recovery_key` removes hot/cold recovery separation.
    SpendingKeyEqualsRecoveryKey,
    /// `payout_recipient == Some(spending_key)` allows the hot key to sweep into itself.
    PayoutRecipientIsSpendingKey,
    /// `period_blocks == 0` is invalid.
    ZeroPeriodBlocks,
    /// `budget_micronoid == 0` leaves no spending capacity.
    ZeroBudget,
    /// `max_payout_micronoid == 0` forbids any positive continuing payout.
    ZeroMaxPayout,
    /// `max_payout_micronoid > budget_micronoid` is inconsistent with the period budget cap.
    MaxPayoutExceedsBudget { max_payout: u64, budget: u64 },
    /// `max_fee_micronoid < MIN_CONTINUING_PAYMENT_FEE_BASE` (9,000 μNOID) strands continuing payments.
    MaxFeeBelowMinimumContinuingFee { max_fee: u64, minimum: u64 },
    /// `max_fee_micronoid >= budget_micronoid` leaves zero payout headroom in a period.
    MaxFeeExceedsOrEqualsBudget { max_fee: u64, budget: u64 },
    /// `min_retained_micronoid <= max_fee_micronoid` risks stranding cold recovery with a zero output.
    ReserveNotAboveMaxFee { min_retained: u64, max_fee: u64 },
    /// `recover_at <= start_height` leaves no active spending window.
    RecoverAtNotAfterStart { start_height: u64, recover_at: u64 },
    /// `start_height + period_blocks` or `(recover_at - 1) + period_blocks` overflows `u64`.
    HeightOverflow {
        start_height: u64,
        recover_at: u64,
        period_blocks: u64,
    },
    /// Malformed JSON or parameter decoding failure.
    BadParams(String),
    /// Upstream `period_budget_wallet` construction or opening invariant failure.
    OpeningError(String),
}

impl fmt::Display for MmVaultGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroAddress(field) => write!(f, "{field} must not be the all-zero address"),
            Self::SpendingKeyEqualsRecoveryKey => write!(
                f,
                "spending_key must differ from recovery_key to enforce hot/cold separation"
            ),
            Self::PayoutRecipientIsSpendingKey => write!(
                f,
                "payout_recipient must not equal spending_key: hot key must not self-custody payouts"
            ),
            Self::ZeroPeriodBlocks => write!(f, "period_blocks must be > 0"),
            Self::ZeroBudget => write!(f, "budget_micronoid must be > 0"),
            Self::ZeroMaxPayout => write!(f, "max_payout_micronoid must be > 0"),
            Self::MaxPayoutExceedsBudget { max_payout, budget } => write!(
                f,
                "max_payout_micronoid {max_payout} must not exceed budget_micronoid {budget}"
            ),
            Self::MaxFeeBelowMinimumContinuingFee { max_fee, minimum } => write!(
                f,
                "max_fee_micronoid {max_fee} is below the minimum continuing payment fee {minimum}"
            ),
            Self::MaxFeeExceedsOrEqualsBudget { max_fee, budget } => write!(
                f,
                "max_fee_micronoid {max_fee} must be strictly less than budget_micronoid {budget}"
            ),
            Self::ReserveNotAboveMaxFee {
                min_retained,
                max_fee,
            } => write!(
                f,
                "min_retained_micronoid {min_retained} must be strictly greater than max_fee_micronoid {max_fee} so cold recovery always leaves a positive UTXO output"
            ),
            Self::RecoverAtNotAfterStart {
                start_height,
                recover_at,
            } => write!(
                f,
                "recover_at {recover_at} must be strictly greater than start_height {start_height}"
            ),
            Self::HeightOverflow {
                start_height,
                recover_at,
                period_blocks,
            } => write!(
                f,
                "height schedule overflows u64 (start_height={start_height}, recover_at={recover_at}, period_blocks={period_blocks})"
            ),
            Self::BadParams(msg) => write!(f, "bad mm vault parameters: {msg}"),
            Self::OpeningError(msg) => write!(f, "mm vault opening error: {msg}"),
        }
    }
}

impl std::error::Error for MmVaultGuardError {}

/// Fail-closed safety guard for [`MmVaultParams`].
///
/// Enforces every custody, non-zero address, fee, reserve, budget, and height-overflow
/// invariant before a `period_budget_wallet` opening is built.
pub fn check_mm_vault_params(params: &MmVaultParams) -> Result<(), MmVaultGuardError> {
    if params.spending_key == ZERO_ADDRESS {
        return Err(MmVaultGuardError::ZeroAddress("spending_key"));
    }
    if params.recovery_key == ZERO_ADDRESS {
        return Err(MmVaultGuardError::ZeroAddress("recovery_key"));
    }
    if params.payout_recipient == Some(ZERO_ADDRESS) {
        return Err(MmVaultGuardError::ZeroAddress("payout_recipient"));
    }
    if params.spending_key == params.recovery_key {
        return Err(MmVaultGuardError::SpendingKeyEqualsRecoveryKey);
    }
    if params.payout_recipient == Some(params.spending_key) {
        return Err(MmVaultGuardError::PayoutRecipientIsSpendingKey);
    }
    if params.period_blocks == 0 {
        return Err(MmVaultGuardError::ZeroPeriodBlocks);
    }
    if params.budget_micronoid == 0 {
        return Err(MmVaultGuardError::ZeroBudget);
    }
    if params.max_payout_micronoid == 0 {
        return Err(MmVaultGuardError::ZeroMaxPayout);
    }
    if params.max_payout_micronoid > params.budget_micronoid {
        return Err(MmVaultGuardError::MaxPayoutExceedsBudget {
            max_payout: params.max_payout_micronoid,
            budget: params.budget_micronoid,
        });
    }
    if params.max_fee_micronoid < MIN_CONTINUING_PAYMENT_FEE_BASE {
        return Err(MmVaultGuardError::MaxFeeBelowMinimumContinuingFee {
            max_fee: params.max_fee_micronoid,
            minimum: MIN_CONTINUING_PAYMENT_FEE_BASE,
        });
    }
    if params.max_fee_micronoid >= params.budget_micronoid {
        return Err(MmVaultGuardError::MaxFeeExceedsOrEqualsBudget {
            max_fee: params.max_fee_micronoid,
            budget: params.budget_micronoid,
        });
    }
    let min_safe_reserve = params
        .max_fee_micronoid
        .checked_add(1)
        .ok_or(MmVaultGuardError::ReserveNotAboveMaxFee {
            min_retained: params.min_retained_micronoid,
            max_fee: params.max_fee_micronoid,
        })?;
    if params.min_retained_micronoid < min_safe_reserve {
        return Err(MmVaultGuardError::ReserveNotAboveMaxFee {
            min_retained: params.min_retained_micronoid,
            max_fee: params.max_fee_micronoid,
        });
    }
    if params.recover_at <= params.start_height {
        return Err(MmVaultGuardError::RecoverAtNotAfterStart {
            start_height: params.start_height,
            recover_at: params.recover_at,
        });
    }
    // Check both start_height + period_blocks and (recover_at - 1) + period_blocks:
    // `period_budget_wallet`'s `validate_schedule` requires every claim height `< recover_at`
    // to admit a non-wrapping `height + period_blocks` boundary.
    let start_overflows = params
        .start_height
        .checked_add(params.period_blocks)
        .is_none();
    let last_claim_overflows = params
        .recover_at
        .checked_sub(1)
        .and_then(|last_claim| last_claim.checked_add(params.period_blocks))
        .is_none();
    if start_overflows || last_claim_overflows {
        return Err(MmVaultGuardError::HeightOverflow {
            start_height: params.start_height,
            recover_at: params.recover_at,
            period_blocks: params.period_blocks,
        });
    }
    Ok(())
}

/// Defence-in-depth invariant check applied to any compiled or successor `ObjectOpening`.
///
/// Verifies custody separation, non-zero addresses, mode bits, fee/reserve/payout floors,
/// exact program equivalence against `period_budget_wallet`, and reachable persistent
/// counter bounds (both lower and upper `next_boundary` bounds).
pub fn check_mm_vault_opening(opening: &ObjectOpening) -> Result<(), MmVaultGuardError> {
    opening
        .validate()
        .map_err(|e| MmVaultGuardError::OpeningError(e.to_string()))?;

    if opening.claim_authority == ZERO_ADDRESS {
        return Err(MmVaultGuardError::ZeroAddress("spending_key"));
    }
    if opening.recovery_authority == ZERO_ADDRESS {
        return Err(MmVaultGuardError::ZeroAddress("recovery_key"));
    }
    if opening.claim_authority == opening.recovery_authority {
        return Err(MmVaultGuardError::SpendingKeyEqualsRecoveryKey);
    }
    if opening.recovery_recipient != opening.recovery_authority {
        return Err(MmVaultGuardError::OpeningError(
            "recovery_recipient must equal recovery_authority".into(),
        ));
    }

    let fixed_modes = policy::CLAIM_CONTINUE | policy::RECOVERY_CLOSE;
    let flexible_modes = fixed_modes | policy::ANY_PAYOUT_RECIPIENT;
    if opening.rules.modes != fixed_modes && opening.rules.modes != flexible_modes {
        return Err(MmVaultGuardError::OpeningError(format!(
            "unexpected MM vault mode bits: 0x{:02x}",
            opening.rules.modes
        )));
    }
    let flexible_recipient = opening.rules.modes & policy::ANY_PAYOUT_RECIPIENT != 0;
    if !flexible_recipient {
        if opening.claim_recipient == ZERO_ADDRESS {
            return Err(MmVaultGuardError::ZeroAddress("payout_recipient"));
        }
        if opening.claim_recipient == opening.claim_authority {
            return Err(MmVaultGuardError::PayoutRecipientIsSpendingKey);
        }
    }
    if opening.rules.max_payout == 0 {
        return Err(MmVaultGuardError::ZeroMaxPayout);
    }
    if opening.rules.max_fee < MIN_CONTINUING_PAYMENT_FEE_BASE {
        return Err(MmVaultGuardError::MaxFeeBelowMinimumContinuingFee {
            max_fee: opening.rules.max_fee,
            minimum: MIN_CONTINUING_PAYMENT_FEE_BASE,
        });
    }
    let min_safe_reserve = opening
        .rules
        .max_fee
        .checked_add(1)
        .ok_or(MmVaultGuardError::ReserveNotAboveMaxFee {
            min_retained: opening.rules.min_retained,
            max_fee: opening.rules.max_fee,
        })?;
    if opening.rules.min_retained < min_safe_reserve {
        return Err(MmVaultGuardError::ReserveNotAboveMaxFee {
            min_retained: opening.rules.min_retained,
            max_fee: opening.rules.max_fee,
        });
    }
    if opening.deadline == 0 {
        return Err(MmVaultGuardError::OpeningError(
            "deadline (recover_at) must be > 0".into(),
        ));
    }

    // Verify the 16-instruction program is a genuine `period_budget_wallet` program
    // by recovering `(start_height, budget, period_blocks)` from steps 0, 3, and 4
    // and checking canonical program + policy equivalence.
    let step0 = Instruction::from_fields(opening.program[0])
        .ok_or_else(|| MmVaultGuardError::OpeningError("invalid instruction at step 0".into()))?;
    let step3 = Instruction::from_fields(opening.program[3])
        .ok_or_else(|| MmVaultGuardError::OpeningError("invalid instruction at step 3".into()))?;
    let step4 = Instruction::from_fields(opening.program[4])
        .ok_or_else(|| MmVaultGuardError::OpeningError("invalid instruction at step 4".into()))?;
    if step0.opcode != Opcode::AssertLessOrEqual
        || step3.opcode != Opcode::Move
        || step4.opcode != Opcode::Add
    {
        return Err(MmVaultGuardError::OpeningError(
            "opening program is not period_budget_wallet".into(),
        ));
    }

    let start_height = step0.immediate;
    let budget_micronoid = step3.immediate;
    let period_blocks = step4.immediate;

    let reconstructed = MmVaultParams {
        spending_key: opening.claim_authority,
        recovery_key: opening.recovery_authority,
        payout_recipient: if flexible_recipient {
            None
        } else {
            Some(opening.claim_recipient)
        },
        start_height,
        period_blocks,
        budget_micronoid,
        max_payout_micronoid: opening.rules.max_payout,
        min_retained_micronoid: opening.rules.min_retained,
        recover_at: opening.deadline,
        max_fee_micronoid: opening.rules.max_fee,
    };
    check_mm_vault_params(&reconstructed)?;

    let canonical = period_budget_wallet(
        reconstructed.spending_key,
        reconstructed.recovery_key,
        reconstructed.payout_recipient,
        PeriodBudget {
            start_height,
            period_blocks,
            budget: budget_micronoid,
            recover_at: opening.deadline,
            max_fee: opening.rules.max_fee,
            max_payout: opening.rules.max_payout,
            min_retained: opening.rules.min_retained,
        },
    )
    .map_err(|e| MmVaultGuardError::OpeningError(e.to_string()))?;

    if opening.program != canonical.program
        || opening.claim_recipient != canonical.claim_recipient
        || opening.recovery_recipient != canonical.recovery_recipient
        || opening.rules != canonical.rules
    {
        return Err(MmVaultGuardError::OpeningError(
            "opening does not match canonical period_budget_wallet program and policy".into(),
        ));
    }

    let [remaining_budget, next_boundary] = unpack_state(opening.state);
    if remaining_budget > budget_micronoid {
        return Err(MmVaultGuardError::OpeningError(format!(
            "state remaining_budget {remaining_budget} exceeds period budget {budget_micronoid}"
        )));
    }
    let initial_boundary = start_height
        .checked_add(period_blocks)
        .ok_or_else(|| MmVaultGuardError::OpeningError("initial boundary overflow".into()))?;
    if next_boundary < initial_boundary {
        return Err(MmVaultGuardError::OpeningError(format!(
            "state next_boundary {next_boundary} precedes initial boundary {initial_boundary}"
        )));
    }
    let max_reachable_boundary = opening
        .deadline
        .checked_sub(1)
        .and_then(|last_claim| last_claim.checked_add(period_blocks))
        .ok_or_else(|| MmVaultGuardError::OpeningError("max reachable boundary overflow".into()))?;
    if next_boundary > max_reachable_boundary {
        return Err(MmVaultGuardError::OpeningError(format!(
            "state next_boundary {next_boundary} exceeds maximum reachable boundary {max_reachable_boundary}"
        )));
    }
    Ok(())
}

/// A guarded, compiled `period_budget_wallet` MM vault ready for funding, RPC creation,
/// and offline proving/verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledMmVault {
    params: MmVaultParams,
    opening: ObjectOpening,
    opening_bytes: [u8; OPENING_BYTES],
}

impl CompiledMmVault {
    pub fn params(&self) -> &MmVaultParams {
        &self.params
    }

    pub fn opening(&self) -> &ObjectOpening {
        &self.opening
    }

    pub fn into_opening(self) -> ObjectOpening {
        self.opening
    }

    /// Committed contract root address (`o1...`) to fund with an ordinary payment.
    pub fn root_address(&self) -> Address {
        self.opening.root()
    }

    /// Canonical 699-byte serialized `ObjectOpening`.
    pub fn opening_bytes(&self) -> &[u8; OPENING_BYTES] {
        &self.opening_bytes
    }

    /// Lowercase hex encoding of the 699-byte `ObjectOpening` (1,398 hex characters).
    pub fn opening_hex(&self) -> String {
        hex(&self.opening_bytes)
    }

    /// Current persistent state registers `[remaining_budget, next_boundary]`.
    pub fn state_counters(&self) -> [u64; 2] {
        state_counters(&self.opening)
    }

    /// Exact JSON definition for `paranoid_createObject` (`{"kind": "period_budget_wallet", ...}`).
    pub fn rpc_definition_json(&self) -> serde_json::Value {
        self.params.rpc_definition_json()
    }
}

/// Validate [`MmVaultParams`] with [`check_mm_vault_params`] and compile the real
/// vendored `period_budget_wallet` [`ObjectOpening`].
pub fn build_mm_vault(params: &MmVaultParams) -> Result<CompiledMmVault, MmVaultGuardError> {
    check_mm_vault_params(params)?;

    let terms = PeriodBudget {
        start_height: params.start_height,
        period_blocks: params.period_blocks,
        budget: params.budget_micronoid,
        recover_at: params.recover_at,
        max_fee: params.max_fee_micronoid,
        max_payout: params.max_payout_micronoid,
        min_retained: params.min_retained_micronoid,
    };

    let opening = period_budget_wallet(
        params.spending_key,
        params.recovery_key,
        params.payout_recipient,
        terms,
    )
    .map_err(|e| MmVaultGuardError::OpeningError(e.to_string()))?;

    check_mm_vault_opening(&opening)?;

    // Ensure `period_budget_wallet` did not silently clamp `min_retained` or alter state.
    if opening.rules.min_retained != params.min_retained_micronoid {
        return Err(MmVaultGuardError::OpeningError(format!(
            "compiled min_retained {} diverged from requested {}",
            opening.rules.min_retained, params.min_retained_micronoid
        )));
    }
    let initial_boundary = params
        .start_height
        .checked_add(params.period_blocks)
        .ok_or(MmVaultGuardError::HeightOverflow {
            start_height: params.start_height,
            recover_at: params.recover_at,
            period_blocks: params.period_blocks,
        })?;
    let expected_state = [params.budget_micronoid, initial_boundary];
    if unpack_state(opening.state) != expected_state {
        return Err(MmVaultGuardError::OpeningError(format!(
            "unexpected initial state {:?}, expected {:?}",
            unpack_state(opening.state),
            expected_state
        )));
    }

    let opening_bytes = opening
        .to_bytes()
        .map_err(|e| MmVaultGuardError::OpeningError(e.to_string()))?;

    Ok(CompiledMmVault {
        params: *params,
        opening,
        opening_bytes,
    })
}

/// Unpack persistent state counters `[remaining_budget, next_boundary]` from an opening.
pub fn state_counters(opening: &ObjectOpening) -> [u64; 2] {
    unpack_state(opening.state)
}

/// Unified error type for constructing, proving, or verifying MM vault calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmVaultCallError {
    /// Opening failed [`check_mm_vault_opening`] guard validation.
    Guard(MmVaultGuardError),
    /// Continuing payment attempted with `payout_amount == 0`.
    ZeroPayout,
    /// Recovery close attempted with zero output (`input.amount <= fee`).
    ZeroRecoveryOutput,
    /// Fee is below the consensus/relay minimum for this call shape.
    FeeBelowMinimum { fee: u64, minimum: u64 },
    /// Underlying Parano1d `ObjectOpening` call check error.
    Object(ObjectError),
    /// `noid_gkr` authorization proving error.
    Prove(ProveAuthorizationError),
    /// `noid_gkr` authorization verification error.
    Verify(VerifyAuthorizationError),
}

impl fmt::Display for MmVaultCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Guard(e) => write!(f, "mm vault guard error: {e}"),
            Self::ZeroPayout => write!(f, "continuing spend payout_amount must be > 0"),
            Self::ZeroRecoveryOutput => {
                write!(f, "recovery close swept output amount must be > 0")
            }
            Self::FeeBelowMinimum { fee, minimum } => write!(
                f,
                "mm vault call fee {fee} is below minimum required fee {minimum}"
            ),
            Self::Object(e) => write!(f, "mm vault call object error: {e}"),
            Self::Prove(e) => write!(f, "mm vault call prove error: {e:?}"),
            Self::Verify(e) => write!(f, "mm vault call verify error: {e:?}"),
        }
    }
}

impl std::error::Error for MmVaultCallError {}

impl From<MmVaultGuardError> for MmVaultCallError {
    fn from(err: MmVaultGuardError) -> Self {
        Self::Guard(err)
    }
}

impl From<ObjectError> for MmVaultCallError {
    fn from(err: ObjectError) -> Self {
        Self::Object(err)
    }
}

impl From<ProveAuthorizationError> for MmVaultCallError {
    fn from(err: ProveAuthorizationError) -> Self {
        Self::Prove(err)
    }
}

impl From<VerifyAuthorizationError> for MmVaultCallError {
    fn from(err: VerifyAuthorizationError) -> Self {
        Self::Verify(err)
    }
}

/// Result of constructing and proving a continuing hot-key spend call.
#[derive(Debug, Clone)]
pub struct ProvenContinuingSpend {
    pub page: TxPage,
    pub bundle: WalletAuthorizationBundle,
    /// Successor opening with updated `[remaining_budget, next_boundary]` counters.
    pub successor: ObjectOpening,
    /// Ready-to-use `TxInput` for chaining the next call against the successor slot.
    pub next_input: TxInput,
    /// Unpacked successor counters `[remaining_budget, next_boundary]`.
    pub next_state: [u64; 2],
    /// Authority verified by `check_call` (always `spending_key`).
    pub authority: Address,
}

/// Result of constructing and proving a terminal cold-key recovery close call.
#[derive(Debug, Clone)]
pub struct ProvenRecoveryClose {
    pub page: TxPage,
    pub bundle: WalletAuthorizationBundle,
    /// Authority verified by `check_call` (always `recovery_key`).
    pub authority: Address,
    /// Net amount swept to `recovery_key` (`input.amount - fee`).
    pub swept_amount: u64,
}

#[allow(clippy::too_many_arguments)]
fn build_continuing_spend_checked(
    opening: &ObjectOpening,
    input: TxInput,
    successor_slot: u32,
    payout_slot: u32,
    payout_recipient: Address,
    payout_amount: u64,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
) -> Result<(TxPage, ObjectOpening, CheckedTransition), MmVaultCallError> {
    check_mm_vault_opening(opening)?;
    if payout_amount == 0 {
        return Err(MmVaultCallError::ZeroPayout);
    }
    if fee < MIN_CONTINUING_PAYMENT_FEE_BASE {
        return Err(MmVaultCallError::FeeBelowMinimum {
            fee,
            minimum: MIN_CONTINUING_PAYMENT_FEE_BASE,
        });
    }
    let payout = TxOutput {
        slot_index: payout_slot,
        amount: payout_amount,
        owner: payout_recipient,
    };
    let page = opening.build_payment(input, successor_slot, fee, epoch_anchor, height, payout)?;
    let checked = opening.check_call(&page, height)?;
    let successor = opening.successor(checked.next);
    check_mm_vault_opening(&successor)?;
    Ok((page, successor, checked))
}

/// Construct a continuing payment page (`outputs[0]` = successor vault, `outputs[1]` = payout)
/// and return the page together with the successor [`ObjectOpening`].
///
/// Enforces [`check_mm_vault_opening`] on both input and successor openings, requires
/// `payout_amount > 0`, and enforces `fee >= MIN_CONTINUING_PAYMENT_FEE_BASE` (9,000 μNOID).
#[allow(clippy::too_many_arguments)]
pub fn build_continuing_spend(
    opening: &ObjectOpening,
    input: TxInput,
    successor_slot: u32,
    payout_slot: u32,
    payout_recipient: Address,
    payout_amount: u64,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
) -> Result<(TxPage, ObjectOpening), MmVaultCallError> {
    let (page, successor, _checked) = build_continuing_spend_checked(
        opening,
        input,
        successor_slot,
        payout_slot,
        payout_recipient,
        payout_amount,
        fee,
        epoch_anchor,
        height,
    )?;
    Ok((page, successor))
}

/// Construct a 1-output continuing call with no payout (`terminal = false`).
///
/// Enforces [`check_mm_vault_opening`] on both input and successor openings and requires
/// `fee >= MIN_CLOSE_FEE` (5,800 μNOID).
///
/// Note: in `period_budget_wallet`, a no-payout continuing call still checks
/// `height >= start_height`, debits `fee` from remaining budget, and resets the
/// window if `height >= next_boundary`.
pub fn build_continuing_noop(
    opening: &ObjectOpening,
    input: TxInput,
    successor_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
) -> Result<(TxPage, ObjectOpening), MmVaultCallError> {
    check_mm_vault_opening(opening)?;
    if fee < MIN_CLOSE_FEE {
        return Err(MmVaultCallError::FeeBelowMinimum {
            fee,
            minimum: MIN_CLOSE_FEE,
        });
    }
    let page = opening.build_call(input, successor_slot, fee, epoch_anchor, height, false)?;
    let checked = opening.check_call(&page, height)?;
    let successor = opening.successor(checked.next);
    check_mm_vault_opening(&successor)?;
    Ok((page, successor))
}

/// Construct and generate a real `noid_gkr` authorization proof (selecting V3/V4 via
/// [`auth_version_at`]) for a continuing spend call authorized by the hot `spending_key`.
///
/// Accepts `&mut [u8; 32]` and wipes the caller's secret buffer in place via volatile writes
/// before proving (and scrubs the internal copy on drop) so no unzeroized copy remains on the
/// caller's stack.
#[allow(clippy::too_many_arguments)]
pub fn prove_continuing_spend(
    opening: &ObjectOpening,
    input: TxInput,
    successor_slot: u32,
    payout_slot: u32,
    payout_recipient: Address,
    payout_amount: u64,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    spending_secret: &mut [u8; 32],
    next_creation_id: u64,
) -> Result<ProvenContinuingSpend, MmVaultCallError> {
    let secret = WipedSecret::take(spending_secret);
    let (page, successor, checked) = build_continuing_spend_checked(
        opening,
        input,
        successor_slot,
        payout_slot,
        payout_recipient,
        payout_amount,
        fee,
        epoch_anchor,
        height,
    )?;
    let version = auth_version_at(height);
    let bundle = prove_experimental_object_authorization_for_version(
        &page,
        opening,
        height,
        secret.witness(),
        version,
    )?;
    let next_input = TxInput {
        slot_index: page.body.outputs[0].slot_index,
        amount: page.body.outputs[0].amount,
        creation_id: next_creation_id,
    };
    Ok(ProvenContinuingSpend {
        page,
        bundle,
        next_state: state_counters(&successor),
        successor,
        next_input,
        authority: checked.authority,
    })
}

fn build_recovery_close_checked(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
) -> Result<(TxPage, CheckedTransition), MmVaultCallError> {
    check_mm_vault_opening(opening)?;
    if fee < MIN_CLOSE_FEE {
        return Err(MmVaultCallError::FeeBelowMinimum {
            fee,
            minimum: MIN_CLOSE_FEE,
        });
    }
    let page = opening.build_call(input, output_slot, fee, epoch_anchor, height, true)?;
    if page.body.outputs[0].amount == 0 {
        return Err(MmVaultCallError::ZeroRecoveryOutput);
    }
    let checked = opening.check_call(&page, height)?;
    Ok((page, checked))
}

/// Construct a terminal recovery close page (`terminal = true`) sweeping the full
/// remaining balance minus `fee` to `recovery_key`.
///
/// Enforces [`check_mm_vault_opening`], `fee >= MIN_CLOSE_FEE` (5,800 μNOID), and
/// non-zero swept output (`outputs[0].amount > 0`).
pub fn build_recovery_close(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
) -> Result<TxPage, MmVaultCallError> {
    let (page, _checked) =
        build_recovery_close_checked(opening, input, output_slot, fee, epoch_anchor, height)?;
    Ok(page)
}

/// Construct and generate a real `noid_gkr` authorization proof (selecting V3/V4 via
/// [`auth_version_at`]) for a terminal recovery close authorized by the cold `recovery_key`
/// at `height >= recover_at`.
///
/// Accepts `&mut [u8; 32]` and wipes the caller's secret buffer in place via volatile writes
/// before proving (and scrubs the internal copy on drop) so no unzeroized copy remains on the
/// caller's stack.
#[allow(clippy::too_many_arguments)]
pub fn prove_recovery_close(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    recovery_secret: &mut [u8; 32],
) -> Result<ProvenRecoveryClose, MmVaultCallError> {
    let secret = WipedSecret::take(recovery_secret);
    let (page, checked) =
        build_recovery_close_checked(opening, input, output_slot, fee, epoch_anchor, height)?;
    let version = auth_version_at(height);
    let bundle = prove_experimental_object_authorization_for_version(
        &page,
        opening,
        height,
        secret.witness(),
        version,
    )?;
    let swept_amount = page.body.outputs[0].amount;
    Ok(ProvenRecoveryClose {
        page,
        bundle,
        authority: checked.authority,
        swept_amount,
    })
}

/// Verify a real `noid_gkr` authorization bundle (selecting V3/V4 via [`auth_version_at`])
/// for any MM vault call (continuing spend or terminal recovery close), checking
/// [`check_mm_vault_opening`] first and returning the verified [`CheckedTransition`].
pub fn verify_mm_vault_call(
    page: &TxPage,
    opening: &ObjectOpening,
    height: u64,
    bundle: &WalletAuthorizationBundle,
) -> Result<CheckedTransition, MmVaultCallError> {
    check_mm_vault_opening(opening)?;
    let version = auth_version_at(height);
    verify_experimental_object_authorization_for_version(page, opening, height, bundle, version)?;
    let checked = opening.check_call(page, height)?;
    Ok(checked)
}
