//! Paranoid Mode Time-Locked Bunker (`timelocked_vault`) L1 consensus wrapper.
//!
//! Wraps Parano1d's native `noid_tx::experimental_object::applications::timelocked_vault`:
//! - Even the owner with the valid cold key CANNOT spend a single μNOID before `unlock_height`.
//! - At or after `unlock_height`, ONLY `owner` can execute a terminal `RECOVERY_CLOSE` sweeping
//!   `balance - fee` back to `owner`.
//! - Secret buffers are wiped in place via volatile writes before proving.

use std::sync::atomic::{compiler_fence, Ordering};

use noid_gkr::wallet_authorization::{
    prove_experimental_object_authorization_for_version,
    verify_experimental_object_authorization_for_version, OwnerAuthWitness,
    WalletAuthorizationBundle,
};
use noid_poseidon2b::primitives::{Address, SpendSecret};
use noid_tx::experimental_object::applications::timelocked_vault;
use noid_tx::experimental_object::{policy, ObjectOpening, OPENING_BYTES};
use noid_tx::{TxInput, TxPage};
use serde::{Deserialize, Serialize};

use crate::{auth_version_at, MIN_CLOSE_FEE, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY};

pub const PARANOID_BUNKER_KIND: &str = "timelocked_vault";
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParanoidBunkerParams {
    pub owner: Address,
    pub unlock_height: u64,
    pub max_fee_micronoid: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerSanityReport {
    pub ok: bool,
    pub owner_valid: bool,
    pub fee_floor_ok: bool,
    pub peak_occupancy_fee_ok: bool,
    pub unlock_height: u64,
    pub opening_bytes: usize,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CompiledParanoidBunker {
    opening: ObjectOpening,
    opening_bytes: [u8; OPENING_BYTES],
    root_address: Address,
}

impl CompiledParanoidBunker {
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

pub fn check_bunker_params(params: &ParanoidBunkerParams) -> Result<(), String> {
    if params.owner == ZERO_ADDRESS {
        return Err("bunker owner address must not be zero".to_string());
    }
    if params.unlock_height == 0 || params.unlock_height > 100_000_000 {
        return Err(format!(
            "bunker unlock_height ({}) must be in 1..=100000000",
            params.unlock_height
        ));
    }
    if params.max_fee_micronoid < MIN_CLOSE_FEE {
        return Err(format!(
            "bunker max_fee_micronoid ({}) is below minimum close fee ({MIN_CLOSE_FEE})",
            params.max_fee_micronoid
        ));
    }
    Ok(())
}

pub fn check_bunker_opening(opening: &ObjectOpening) -> Result<(), String> {
    opening
        .validate()
        .map_err(|e| format!("bunker opening consensus validation failed: {e:?}"))?;
    let canonical = timelocked_vault(
        opening.recovery_authority,
        opening.deadline,
        opening.rules.max_fee,
    );
    if opening.program != canonical.program {
        return Err("bunker opening program is not canonical timelocked_vault".to_string());
    }
    if opening.rules.modes != policy::RECOVERY_CLOSE {
        return Err("bunker opening must allow ONLY RECOVERY_CLOSE".to_string());
    }
    if opening.recovery_authority == ZERO_ADDRESS
        || opening.recovery_authority != opening.recovery_recipient
        || opening.claim_authority != opening.recovery_authority
    {
        return Err("bunker opening owner/recipient mismatch".to_string());
    }
    if opening.deadline == 0 {
        return Err("bunker opening unlock deadline must be > 0".to_string());
    }
    if opening.rules.max_fee < MIN_CLOSE_FEE {
        return Err("bunker opening max_fee below MIN_CLOSE_FEE".to_string());
    }
    Ok(())
}

/// Compile and fail-closed audit a Parano1d L1 `timelocked_vault` Paranoid Bunker.
pub fn build_paranoid_bunker(
    params: &ParanoidBunkerParams,
    allow_low_occupancy_fee: bool,
) -> Result<(CompiledParanoidBunker, BunkerSanityReport), String> {
    check_bunker_params(params)?;
    let peak_ok = params.max_fee_micronoid >= MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
    if !peak_ok && !allow_low_occupancy_fee {
        return Err(format!(
            "bunker max_fee_micronoid ({}) is below 8x peak occupancy floor ({}); raise max_fee to guarantee unlock during congestion",
            params.max_fee_micronoid, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
        ));
    }
    let opening = timelocked_vault(params.owner, params.unlock_height, params.max_fee_micronoid);
    check_bunker_opening(&opening)?;
    let bytes = opening
        .to_bytes()
        .map_err(|e| format!("encode bunker opening: {e:?}"))?;
    let root = opening.root();

    let mut warnings = Vec::new();
    if !peak_ok {
        warnings.push(format!(
            "max_fee_micronoid ({}) is below 8x occupancy floor ({})",
            params.max_fee_micronoid, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY
        ));
    }

    let report = BunkerSanityReport {
        ok: true,
        owner_valid: true,
        fee_floor_ok: params.max_fee_micronoid >= MIN_CLOSE_FEE,
        peak_occupancy_fee_ok: peak_ok,
        unlock_height: params.unlock_height,
        opening_bytes: bytes.len(),
        warnings,
    };

    Ok((
        CompiledParanoidBunker {
            opening,
            opening_bytes: bytes,
            root_address: root,
        },
        report,
    ))
}

#[derive(Clone, Debug)]
pub struct ProvenBunkerUnlock {
    pub page: TxPage,
    pub bundle: WalletAuthorizationBundle,
    pub swept_amount: u64,
}

/// Prove a terminal unlock sweep of a `timelocked_vault` at `height >= unlock_height`.
/// Wipes `owner_secret` in place via volatile writes before proving.
pub fn prove_bunker_unlock(
    opening: &ObjectOpening,
    input: TxInput,
    output_slot: u32,
    fee: u64,
    epoch_anchor: [u8; 32],
    height: u64,
    owner_secret: &mut [u8; 32],
) -> Result<ProvenBunkerUnlock, String> {
    let secret = WipedSecret::take(owner_secret);
    check_bunker_opening(opening)?;
    if height < opening.deadline {
        return Err(format!(
            "Paranoid Bunker is consensus-locked until block {} ({} blocks remaining; no early exit)",
            opening.deadline,
            opening.deadline - height
        ));
    }
    if fee < MIN_CLOSE_FEE || fee > opening.rules.max_fee {
        return Err(format!(
            "unlock fee {fee} out of allowed range [{MIN_CLOSE_FEE}, {}]",
            opening.rules.max_fee
        ));
    }
    if input.amount <= fee {
        return Err("bunker balance is too small to cover close fee".to_string());
    }
    let page = opening
        .build_call(input, output_slot, fee, epoch_anchor, height, true)
        .map_err(|e| format!("build bunker unlock page: {e:?}"))?;
    let checked = opening
        .check_call(&page, height)
        .map_err(|e| format!("bunker consensus check_call failed: {e:?}"))?;
    if !checked.terminal {
        return Err("bunker unlock transition must be terminal".to_string());
    }
    let version = auth_version_at(height);
    let witness = OwnerAuthWitness::new(SpendSecret::from_bytes(secret.0));
    let bundle = prove_experimental_object_authorization_for_version(
        &page, opening, height, witness, version,
    )
    .map_err(|e| format!("prove bunker unlock GKR failed: {e:?}"))?;

    verify_experimental_object_authorization_for_version(&page, opening, height, &bundle, version)
        .map_err(|e| format!("verify bunker unlock GKR failed: {e:?}"))?;

    Ok(ProvenBunkerUnlock {
        page,
        bundle,
        swept_amount: input.amount - fee,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr;

    #[test]
    fn paranoid_bunker_refuses_early_unlock_and_proves_at_maturity() {
        let owner_raw = [0x42u8; 32];
        let owner = addr(owner_raw);
        let params = ParanoidBunkerParams {
            owner,
            unlock_height: 310_000,
            max_fee_micronoid: MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY,
        };
        let (compiled, report) = build_paranoid_bunker(&params, false).expect("valid bunker");
        assert!(report.ok);
        assert_eq!(report.opening_bytes, 699);

        let input = TxInput {
            slot_index: 5,
            creation_id: 1,
            amount: 1_000_000_000, // 1,000 NOID locked
        };
        let fee = MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY;
        let anchor = [0x77u8; 32];

        // Even with the real owner secret, 1 block early MUST fail at L1 consensus (and wipe secret!).
        let mut early_secret = owner_raw;
        let early = prove_bunker_unlock(
            compiled.opening(),
            input,
            6,
            fee,
            anchor,
            309_999,
            &mut early_secret,
        );
        assert!(early.is_err());
        assert_eq!(early_secret, [0u8; 32]);

        // At unlock_height -> proves & verifies cleanly!
        let mut ok_secret = owner_raw;
        let unlocked = prove_bunker_unlock(
            compiled.opening(),
            input,
            6,
            fee,
            anchor,
            310_000,
            &mut ok_secret,
        )
        .expect("unlock at maturity must prove & verify");
        assert_eq!(ok_secret, [0u8; 32]);
        assert_eq!(unlocked.swept_amount, 1_000_000_000 - fee);
        assert_eq!(unlocked.page.body.outputs[0].owner, owner);
    }
}
