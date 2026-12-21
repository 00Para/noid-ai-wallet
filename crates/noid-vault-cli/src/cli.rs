//! Strict fail-closed CLI dispatcher for `noid-vault-cli`.
//!
//! Security boundary:
//! - Secrets/passphrases are NEVER accepted on CLI flags (`is_forbidden_secret_flag`).
//! - Passphrases are read ONLY from a `0600` regular file (`--passphrase-file`) or stdin (`--passphrase-stdin`).
//! - All output is clean JSON on stdout; human-readable error strings go to stderr with non-zero exit.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use noid_vault_core::{parse_noid_address, MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY};
use serde_json::{json, Value};

use crate::backup::{pack_backup, restore_backup, verify_backup};
use crate::bunker::{create_bunker, status_bunker, unlock_bunker, CreateBunkerRequest};
use crate::contracts::{
    cancel_subscription_with_backup, create_escrow_with_backup, create_subscription_with_backup,
    pull_subscription_with_backup, settle_escrow_with_backup, status_escrow, status_subscription,
    sync_subscription_successor, CreateEscrowRequest, CreateSubRequest,
};
use crate::engine::{
    create_vault, list_receipts, offline_vault_status, pay_from_vault_with_backup,
    recover_vault_with_options, simulate_attack, sync_vault, CreateVaultRequest, PayRequest,
    DEFAULT_LOCK_TIMEOUT,
};
use crate::fs_hardening::{
    lock_vault_file, read_regular_file_bounded, read_secret_file_0600, read_stdin_bounded,
    system_now_unix, MAX_SECRET_FILE_BYTES,
};
use crate::policy::{
    append_audit_entry, clear_freeze_marker, is_freeze_marker_active, write_freeze_marker,
    AuditEntry, HostPolicy,
};
use crate::rpc::{
    validate_remote_pair, verify_dual_rpc_consensus, ExecHttpsJsonRpc, VaultRpcClient,
    DEFAULT_RPC_TIMEOUT,
};
use crate::secret::{KdfParams, Passphrase, WalletFile, WalletKey};
use crate::store::{inspect_shard_pool, repair_successor_log, AgentVaultState};

pub const USAGE: &str = "\
noid-vault-cli — Parano1d L1 consensus guardrail CLI (NOID AI Wallet v1.0.3)

Commands:
  keygen         --role <spending|recovery|funding> --out <file> (--passphrase-file <file> | --passphrase-stdin)
  create         --vault <file> --vault-id <id> [--label <name>]
                 --spending-key <addr> --recovery-key <addr> [--payout-recipient <addr>]
                 --start-height <u64> --period-blocks <u64> --budget-micronoid <u64>
                 --max-payout-micronoid <u64> --min-retained-micronoid <u64>
                 --recover-at <u64> [--max-fee-micronoid <u64>] [--allow-low-occupancy-fee]
                 [--backup-out <file> (--backup-passphrase-file <file> | --backup-passphrase-stdin)]
  status         --vault <file> [--noid-rpc <url> ...]
  sync           --vault <file> --noid-rpc <url> [--noid-rpc <url2>]
                 [--backup-out <file> --backup-passphrase-file <file>]
  pay            --vault <file> --to <addr> --amount-micronoid <u64> [--memo <text>]
                 --noid-rpc <url> [--noid-rpc <url2>] [--contract-file <file>]
                 [--wallet <file> (--passphrase-file <file> | --passphrase-stdin)]
                 [--backup-out <file> --backup-passphrase-file <file>]
                 [--dry-run] [--human-approved] [--retry-pending] [--enforce-tripwire] [--allow-multi-utxo]
  receipts       --vault <file> [--limit <n>]
  recover        --vault <file> --noid-rpc <url> [--noid-rpc <url2>] [--root-address <addr>]
                 [--wallet <file> (--passphrase-file <file> | --passphrase-stdin)]
                 [--backup-out <file> --backup-passphrase-file <file>] [--dry-run]
  repair-log     --vault <file>
  backup         --vault <file> --out <file> (--passphrase-file <file> | --passphrase-stdin)
  verify-backup  --backup <file> (--passphrase-file <file> | --passphrase-stdin)
  restore        --backup <file> --vault <file> (--passphrase-file <file> | --passphrase-stdin) [--overwrite]
  policy         <show|freeze|unfreeze|set> --vault <file> [options]
  bunker         <create|status|unlock> --bunker <file> [options]
  escrow         <create|status|claim|refund> --escrow <file> [--vault <file> --backup-out <file> --backup-passphrase-file <file>] [options]
  sub            <create|status|pull|cancel|sync-successor> --sub <file> [--vault <file> --backup-out <file> --backup-passphrase-file <file>] [options]
  shards         --vault <file1> [--vault <file2> ...] [--tip <u64>]
  simulate-attack --vault <file> [--amount-micronoid <u64>] [--trigger-tripwire]
  smoke-remote   --noid-rpc <https1> --noid-rpc <https2> [--timeout-ms <ms>]
";

fn is_forbidden_secret_flag(name: &str) -> bool {
    matches!(
        name,
        "secret"
            | "secret-hex"
            | "passphrase"
            | "passphrase-hex"
            | "password"
            | "spending-secret"
            | "recovery-secret"
            | "private-key"
            | "backup-passphrase"
    )
}

fn parse_flags(
    args: &[String],
    value_flags: &[&str],
    multi_flags: &[&str],
    bool_flags: &[&str],
) -> Result<HashMap<String, Vec<String>>, String> {
    let mut flags: HashMap<String, Vec<String>> = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            return Err(USAGE.to_string());
        }
        let Some(raw_key) = arg.strip_prefix("--") else {
            return Err(format!("unexpected positional argument {arg:?}"));
        };
        let (name, has_eq) = match raw_key.split_once('=') {
            Some((k, _)) => (k, true),
            None => (raw_key, false),
        };
        if is_forbidden_secret_flag(name) {
            return Err(
                "secrets and passphrases are never accepted on CLI flags; use --passphrase-file (0600) or --passphrase-stdin"
                    .to_string(),
            );
        }
        if has_eq {
            return Err(format!(
                "flag --{name}: pass value as a separate argument (never --flag=value)"
            ));
        }
        if bool_flags.contains(&name) {
            if flags.contains_key(name) {
                return Err(format!("duplicate flag --{name}"));
            }
            flags.insert(name.to_string(), vec!["true".to_string()]);
            i += 1;
        } else if value_flags.contains(&name) || multi_flags.contains(&name) {
            if !multi_flags.contains(&name) && flags.contains_key(name) {
                return Err(format!("duplicate flag --{name}"));
            }
            let Some(val) = args.get(i + 1) else {
                return Err(format!("flag --{name} requires a value"));
            };
            flags.entry(name.to_string()).or_default().push(val.clone());
            i += 2;
        } else {
            return Err(format!("unknown flag --{name}"));
        }
    }
    Ok(flags)
}

fn opt<'a>(flags: &'a HashMap<String, Vec<String>>, k: &str) -> Option<&'a str> {
    flags.get(k).and_then(|v| v.first()).map(String::as_str)
}

fn req<'a>(flags: &'a HashMap<String, Vec<String>>, k: &str) -> Result<&'a str, String> {
    opt(flags, k).ok_or_else(|| format!("missing required flag --{k}"))
}

fn has(flags: &HashMap<String, Vec<String>>, k: &str) -> bool {
    flags.contains_key(k)
}

fn parse_u64(flags: &HashMap<String, Vec<String>>, k: &str) -> Result<Option<u64>, String> {
    match opt(flags, k) {
        Some(raw) => raw
            .replace('_', "")
            .parse::<u64>()
            .map(Some)
            .map_err(|e| format!("--{k}: invalid u64 {raw:?}: {e}")),
        None => Ok(None),
    }
}

fn req_u64(flags: &HashMap<String, Vec<String>>, k: &str) -> Result<u64, String> {
    parse_u64(flags, k)?.ok_or_else(|| format!("missing required flag --{k}"))
}

fn select_kdf(flags: &HashMap<String, Vec<String>>) -> Result<KdfParams, String> {
    if has(flags, "fast-kdf") {
        #[cfg(any(test, feature = "dev"))]
        {
            return Ok(KdfParams::fast_for_tests());
        }
        #[cfg(not(any(test, feature = "dev")))]
        {
            return Err("--fast-kdf is disabled in production builds".to_string());
        }
    }
    Ok(KdfParams::production())
}

fn read_passphrase(
    flags: &HashMap<String, Vec<String>>,
    file_flag: &str,
    stdin_flag: &str,
) -> Result<Passphrase, String> {
    let from_file = opt(flags, file_flag);
    let from_stdin = has(flags, stdin_flag);
    match (from_file, from_stdin) {
        (Some(path), false) => {
            let raw = read_secret_file_0600(&PathBuf::from(path))?;
            Passphrase::new(raw.to_string())
        }
        (None, true) => {
            let raw = read_stdin_bounded()?;
            let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
            Passphrase::new(trimmed)
        }
        (Some(_), true) => Err(format!("specify only one of --{file_flag} or --{stdin_flag}")),
        (None, false) => Err(format!("passphrase required via --{file_flag} or --{stdin_flag}")),
    }
}

pub fn run_cli(args: &[String]) -> Result<Value, String> {
    let Some(cmd) = args.first() else {
        return Err(USAGE.to_string());
    };
    if cmd == "-h" || cmd == "--help" {
        return Err(USAGE.to_string());
    }
    match cmd.as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "create" => cmd_create(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "sync" => cmd_sync(&args[1..]),
        "pay" => cmd_pay(&args[1..]),
        "receipts" => cmd_receipts(&args[1..]),
        "recover" => cmd_recover(&args[1..]),
        "repair-log" => cmd_repair_log(&args[1..]),
        "backup" => cmd_backup(&args[1..]),
        "verify-backup" => cmd_verify_backup(&args[1..]),
        "restore" => cmd_restore(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "bunker" => cmd_bunker(&args[1..]),
        "escrow" => cmd_escrow(&args[1..]),
        "sub" => cmd_sub(&args[1..]),
        "shards" => cmd_shards(&args[1..]),
        "simulate-attack" => cmd_simulate_attack(&args[1..]),
        "smoke-remote" => cmd_smoke_remote(&args[1..]),
        other => Err(format!("unknown command {other:?}\n{USAGE}")),
    }
}

fn cmd_keygen(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &["role", "out", "passphrase-file"],
        &[],
        &["passphrase-stdin", "fast-kdf"],
    )?;
    let role = req(&flags, "role")?;
    let out = PathBuf::from(req(&flags, "out")?);
    let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
    let kdf = select_kdf(&flags)?;

    let key = WalletKey::generate()?;
    let wf = WalletFile::seal_key(role, &key, &pass, kdf)?;
    wf.save_new(&out)?;
    Ok(json!({
        "ok": true,
        "role": wf.role,
        "address": wf.address,
        "wallet_path": out.display().to_string(),
    }))
}

fn cmd_create(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &[
            "vault",
            "vault-id",
            "label",
            "spending-key",
            "recovery-key",
            "payout-recipient",
            "start-height",
            "period-blocks",
            "budget-micronoid",
            "max-payout-micronoid",
            "min-retained-micronoid",
            "recover-at",
            "max-fee-micronoid",
            "backup-out",
            "backup-passphrase-file",
        ],
        &[],
        &["allow-low-occupancy-fee", "backup-passphrase-stdin", "fast-kdf"],
    )?;

    let backup_out = opt(&flags, "backup-out").map(PathBuf::from);
    let backup_passphrase = if backup_out.is_some() {
        Some(read_passphrase(
            &flags,
            "backup-passphrase-file",
            "backup-passphrase-stdin",
        )?)
    } else {
        None
    };

    let req_obj = CreateVaultRequest {
        vault_path: PathBuf::from(req(&flags, "vault")?),
        vault_id: req(&flags, "vault-id")?.to_string(),
        label: opt(&flags, "label").unwrap_or("").to_string(),
        spending_key: req(&flags, "spending-key")?.to_string(),
        recovery_key: req(&flags, "recovery-key")?.to_string(),
        payout_recipient: opt(&flags, "payout-recipient").map(str::to_string),
        start_height: req_u64(&flags, "start-height")?,
        period_blocks: req_u64(&flags, "period-blocks")?,
        budget_micronoid: req_u64(&flags, "budget-micronoid")?,
        max_payout_micronoid: req_u64(&flags, "max-payout-micronoid")?,
        min_retained_micronoid: req_u64(&flags, "min-retained-micronoid")?,
        recover_at: req_u64(&flags, "recover-at")?,
        max_fee_micronoid: parse_u64(&flags, "max-fee-micronoid")?
            .unwrap_or(MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY),
        allow_low_occupancy_fee: has(&flags, "allow-low-occupancy-fee"),
        backup_out,
        backup_passphrase,
        kdf_params: select_kdf(&flags)?,
    };

    let rep = create_vault(&req_obj)?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn load_rpc_urls(flags: &HashMap<String, Vec<String>>) -> Result<Vec<String>, String> {
    let mut urls = flags.get("noid-rpc").cloned().unwrap_or_default();
    if let Some(rf) = opt(flags, "noid-rpc-file") {
        // H1: Read RPC URLs (which may contain API keys) from a 0600 file instead of argv/ps.
        let bytes = read_regular_file_bounded(&PathBuf::from(rf), MAX_SECRET_FILE_BYTES, true)?;
        let txt = String::from_utf8(bytes)
            .map_err(|_| "noid-rpc-file is not valid UTF-8".to_string())?;
        let trimmed = txt.trim();
        if trimmed.starts_with('[') {
            let parsed: Vec<String> = serde_json::from_str(trimmed)
                .map_err(|e| format!("parse noid-rpc-file JSON array: {e}"))?;
            urls.extend(parsed);
        } else {
            for line in trimmed.lines() {
                let l = line.trim();
                if !l.is_empty() && !l.starts_with('#') {
                    urls.push(l.to_string());
                }
            }
        }
    }
    Ok(urls)
}

fn cmd_status(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(args, &["vault", "timeout-ms", "noid-rpc-file"], &["noid-rpc"], &[])?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let rpcs = load_rpc_urls(&flags)?;
    if rpcs.is_empty() {
        let rep = offline_vault_status(&vault)?;
        return serde_json::to_value(rep).map_err(|e| e.to_string());
    }
    let timeout = parse_u64(&flags, "timeout-ms")?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_RPC_TIMEOUT);
    let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
    client.preflight().map_err(|e| e.to_string())?;
    let rep = sync_vault(&vault, &client, None)?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_sync(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &[
            "vault",
            "timeout-ms",
            "noid-rpc-file",
            "backup-out",
            "backup-passphrase-file",
        ],
        &["noid-rpc"],
        &["fast-kdf"],
    )?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let rpcs = load_rpc_urls(&flags)?;
    let timeout = parse_u64(&flags, "timeout-ms")?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_RPC_TIMEOUT);
    let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
    client.preflight().map_err(|e| e.to_string())?;

    let kdf = select_kdf(&flags)?;
    let backup_out = opt(&flags, "backup-out").map(PathBuf::from);
    let backup_pass = if backup_out.is_some() {
        let pf = req(&flags, "backup-passphrase-file")?;
        let raw = read_secret_file_0600(&PathBuf::from(pf))?;
        Some(Passphrase::new(raw.to_string())?)
    } else {
        None
    };

    let rep = match (&backup_out, &backup_pass) {
        (Some(p), Some(pass)) => sync_vault(&vault, &client, Some((p.as_path(), pass, kdf)))?,
        _ => sync_vault(&vault, &client, None)?,
    };
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_pay(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &[
            "vault",
            "to",
            "amount-micronoid",
            "memo",
            "wallet",
            "passphrase-file",
            "noid-rpc-file",
            "backup-out",
            "backup-passphrase-file",
            "contract-file",
            "timeout-ms",
        ],
        &["noid-rpc"],
        &[
            "dry-run",
            "human-approved",
            "retry-pending",
            "enforce-tripwire",
            "allow-multi-utxo",
            "passphrase-stdin",
            "fast-kdf",
        ],
    )?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let rpcs = load_rpc_urls(&flags)?;
    let timeout = parse_u64(&flags, "timeout-ms")?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_RPC_TIMEOUT);
    let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
    client.preflight().map_err(|e| e.to_string())?;

    let dry_run = has(&flags, "dry-run");
    let retry_pending = has(&flags, "retry-pending");
    let to = if retry_pending {
        opt(&flags, "to").unwrap_or("").to_string()
    } else {
        req(&flags, "to")?.to_string()
    };
    let amount = if retry_pending {
        parse_u64(&flags, "amount-micronoid")?.unwrap_or(0)
    } else {
        req_u64(&flags, "amount-micronoid")?
    };
    let memo = opt(&flags, "memo").unwrap_or("").to_string();

    let pay_req = PayRequest {
        vault_path: vault,
        to,
        amount_micronoid: amount,
        memo,
        dry_run,
        human_approved: has(&flags, "human-approved"),
        retry_pending,
        enforce_tripwire: has(&flags, "enforce-tripwire"),
        contract_file: opt(&flags, "contract-file").map(PathBuf::from),
        allow_multi_utxo: has(&flags, "allow-multi-utxo"),
    };

    let wallet_and_pass = if !dry_run && !retry_pending {
        let wpath = PathBuf::from(req(&flags, "wallet")?);
        let wf = WalletFile::load(&wpath)?;
        let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
        Some((wf, pass))
    } else {
        None
    };

    let kdf = select_kdf(&flags)?;
    let backup_out = opt(&flags, "backup-out").map(PathBuf::from);
    let backup_pass = if backup_out.is_some() {
        let pf = req(&flags, "backup-passphrase-file")?;
        let raw = read_secret_file_0600(&PathBuf::from(pf))?;
        Some(Passphrase::new(raw.to_string())?)
    } else {
        None
    };
    let auto_backup = match (&backup_out, &backup_pass) {
        (Some(p), Some(pass)) => Some((p.as_path(), pass, kdf)),
        _ => None,
    };

    let rep = match &wallet_and_pass {
        Some((wf, pass)) => pay_from_vault_with_backup(&pay_req, &client, Some((wf, pass)), auto_backup)?,
        None => pay_from_vault_with_backup(&pay_req, &client, None, auto_backup)?,
    };
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_receipts(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(args, &["vault", "limit"], &[], &[])?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let limit = parse_u64(&flags, "limit")?.unwrap_or(50).min(512) as usize;
    let rep = list_receipts(&vault, limit)?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_recover(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &[
            "vault",
            "wallet",
            "passphrase-file",
            "noid-rpc-file",
            "timeout-ms",
            "root-address",
            "backup-out",
            "backup-passphrase-file",
        ],
        &["noid-rpc"],
        &["dry-run", "passphrase-stdin", "fast-kdf"],
    )?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let rpcs = load_rpc_urls(&flags)?;
    let timeout = parse_u64(&flags, "timeout-ms")?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_RPC_TIMEOUT);
    let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
    client.preflight().map_err(|e| e.to_string())?;

    let dry_run = has(&flags, "dry-run");
    let target_root = opt(&flags, "root-address");
    let wallet_and_pass = if !dry_run {
        let wpath = PathBuf::from(req(&flags, "wallet")?);
        let wf = WalletFile::load(&wpath)?;
        let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
        Some((wf, pass))
    } else {
        None
    };

    let kdf = select_kdf(&flags)?;
    let backup_out = opt(&flags, "backup-out").map(PathBuf::from);
    let backup_pass = if backup_out.is_some() {
        let pf = req(&flags, "backup-passphrase-file")?;
        let raw = read_secret_file_0600(&PathBuf::from(pf))?;
        Some(Passphrase::new(raw.to_string())?)
    } else {
        None
    };
    let auto_backup = match (&backup_out, &backup_pass) {
        (Some(p), Some(pass)) => Some((p.as_path(), pass, kdf)),
        _ => None,
    };

    let rep = match &wallet_and_pass {
        Some((wf, pass)) => recover_vault_with_options(
            &vault,
            &client,
            Some((wf, pass)),
            false,
            target_root,
            auto_backup,
        )?,
        None => recover_vault_with_options(&vault, &client, None, true, target_root, None)?,
    };
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_repair_log(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(args, &["vault"], &[], &[])?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let _lock = lock_vault_file(&vault, DEFAULT_LOCK_TIMEOUT)?;
    let rep = repair_successor_log(&vault)?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_backup(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &["vault", "out", "passphrase-file"],
        &[],
        &["passphrase-stdin", "fast-kdf"],
    )?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let out = PathBuf::from(req(&flags, "out")?);
    let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
    let kdf = select_kdf(&flags)?;
    // C6: Hold exclusive VaultLock across pack_backup + backup_seq update.
    let _lock = lock_vault_file(&vault, DEFAULT_LOCK_TIMEOUT)?;
    let sum = pack_backup(&vault, &out, &pass, kdf)?;
    let mut st = AgentVaultState::load(&vault)?;
    st.backup_seq = sum.seq;
    st.last_backup_at_unix = Some(sum.made_at_unix);
    st.save(&vault)?;
    serde_json::to_value(sum).map_err(|e| e.to_string())
}

fn cmd_verify_backup(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(args, &["backup", "passphrase-file"], &[], &["passphrase-stdin"])?;
    let backup = PathBuf::from(req(&flags, "backup")?);
    let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
    let sum = verify_backup(&backup, &pass)?;
    serde_json::to_value(sum).map_err(|e| e.to_string())
}

fn cmd_restore(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &["backup", "vault", "passphrase-file"],
        &[],
        &["passphrase-stdin", "overwrite"],
    )?;
    let backup = PathBuf::from(req(&flags, "backup")?);
    let vault = PathBuf::from(req(&flags, "vault")?);
    let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
    // C6: Hold exclusive VaultLock during restore.
    let _lock = lock_vault_file(&vault, DEFAULT_LOCK_TIMEOUT)?;
    let sum = restore_backup(&backup, &vault, &pass, has(&flags, "overwrite"))?;
    serde_json::to_value(sum).map_err(|e| e.to_string())
}

fn cmd_policy(args: &[String]) -> Result<Value, String> {
    let Some(sub) = args.first() else {
        return Err("policy requires subcommand: show | freeze | unfreeze | set".to_string());
    };
    let flags = parse_flags(
        &args[1..],
        &[
            "vault",
            "approval-threshold-micronoid",
            "max-single-pay-micronoid",
            "require-allowlist",
            "auto-freeze-on-violation",
            "allow-multi-utxo",
        ],
        &["allow"],
        &["clear-allowlist", "clear-threshold", "clear-max-single-pay"],
    )?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    // M-1: Write the lock-free freeze marker ATOMICALLY FIRST, before acquiring VaultLock,
    // so any in-flight payment that is currently proving aborts immediately before broadcast!
    if sub == "freeze" {
        write_freeze_marker(&vault)?;
    }
    // Serialize policy reads/writes with exclusive VaultLock so freeze cannot be lost!
    let _lock = if sub != "show" {
        Some(lock_vault_file(&vault, DEFAULT_LOCK_TIMEOUT)?)
    } else {
        None
    };
    let st = AgentVaultState::load(&vault)?;
    let mut pol = HostPolicy::load_or_default(&vault)?;

    match sub.as_str() {
        "show" => {
            if is_freeze_marker_active(&vault) {
                pol.frozen = true;
            }
            return serde_json::to_value(pol).map_err(|e| e.to_string());
        }
        "freeze" => {
            pol.frozen = true;
            pol.save(&vault)?;
            let _ = append_audit_entry(
                &vault,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: system_now_unix(),
                    vault_id: st.vault_id,
                    event: "kill_switch_freeze".to_string(),
                    outcome: "frozen".to_string(),
                    to: None,
                    amount_micronoid: None,
                    txid: None,
                    detail: "Agent spending immediately frozen by human operator".into(),
                },
            );
        }
        "unfreeze" => {
            pol.frozen = false;
            pol.last_tripwire_reason = None;
            pol.last_tripwire_at_unix = None;
            pol.save(&vault)?;
            clear_freeze_marker(&vault)?;
            let _ = append_audit_entry(
                &vault,
                AuditEntry {
                    schema: String::new(),
                    timestamp_unix: system_now_unix(),
                    vault_id: st.vault_id,
                    event: "kill_switch_unfreeze".to_string(),
                    outcome: "active".to_string(),
                    to: None,
                    amount_micronoid: None,
                    txid: None,
                    detail: "Agent spending resumed by human operator".into(),
                },
            );
        }
        "set" => {
            if has(&flags, "clear-allowlist") {
                pol.recipient_allowlist.clear();
            }
            if let Some(list) = flags.get("allow") {
                for a in list {
                    let parsed = parse_noid_address(a)?;
                    pol.recipient_allowlist.push(parsed.to_bech32());
                }
            }
            if let Some(req_al) = opt(&flags, "require-allowlist") {
                pol.require_allowlist = match req_al {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--require-allowlist expects true or false".into()),
                };
            }
            if let Some(af) = opt(&flags, "auto-freeze-on-violation") {
                pol.auto_freeze_on_violation = match af {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--auto-freeze-on-violation expects true or false".into()),
                };
            }
            if let Some(amu) = opt(&flags, "allow-multi-utxo") {
                pol.allow_multi_utxo = match amu {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--allow-multi-utxo expects true or false".into()),
                };
            }
            if has(&flags, "clear-threshold") {
                pol.approval_threshold_micronoid = None;
            } else if let Some(t) = parse_u64(&flags, "approval-threshold-micronoid")? {
                pol.approval_threshold_micronoid = Some(t);
            }
            if has(&flags, "clear-max-single-pay") {
                pol.max_single_pay_micronoid = None;
            } else if let Some(c) = parse_u64(&flags, "max-single-pay-micronoid")? {
                pol.max_single_pay_micronoid = Some(c);
            }
            pol.save(&vault)?;
        }
        other => return Err(format!("unknown policy subcommand {other:?}")),
    }

    Ok(json!({
        "ok": true,
        "policy": pol,
    }))
}

fn cmd_bunker(args: &[String]) -> Result<Value, String> {
    let Some(sub) = args.first() else {
        return Err("bunker requires subcommand: create | status | unlock".to_string());
    };
    match sub.as_str() {
        "create" => {
            let flags = parse_flags(
                &args[1..],
                &[
                    "bunker",
                    "bunker-id",
                    "label",
                    "owner-address",
                    "unlock-height",
                    "max-fee-micronoid",
                    "backup-out",
                    "backup-passphrase-file",
                ],
                &[],
                &["allow-low-occupancy-fee", "backup-passphrase-stdin", "fast-kdf"],
            )?;
            let backup_out = opt(&flags, "backup-out").map(PathBuf::from);
            let backup_passphrase = if backup_out.is_some() {
                Some(read_passphrase(
                    &flags,
                    "backup-passphrase-file",
                    "backup-passphrase-stdin",
                )?)
            } else {
                None
            };
            let rep = create_bunker(&CreateBunkerRequest {
                bunker_path: PathBuf::from(req(&flags, "bunker")?),
                bunker_id: req(&flags, "bunker-id")?.to_string(),
                label: opt(&flags, "label").unwrap_or("Paranoid Bunker").to_string(),
                owner_address: req(&flags, "owner-address")?.to_string(),
                unlock_height: req_u64(&flags, "unlock-height")?,
                max_fee_micronoid: parse_u64(&flags, "max-fee-micronoid")?
                    .unwrap_or(MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY),
                allow_low_occupancy_fee: has(&flags, "allow-low-occupancy-fee"),
                backup_out,
                backup_passphrase,
                kdf_params: select_kdf(&flags)?,
            })?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "status" => {
            let flags = parse_flags(&args[1..], &["bunker", "timeout-ms", "noid-rpc-file"], &["noid-rpc"], &[])?;
            let bunker = PathBuf::from(req(&flags, "bunker")?);
            let rpcs = load_rpc_urls(&flags)?;
            if rpcs.is_empty() {
                let rep = status_bunker(&bunker, None)?;
                return serde_json::to_value(rep).map_err(|e| e.to_string());
            }
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            let rep = status_bunker(&bunker, Some(&client))?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "unlock" => {
            let flags = parse_flags(
                &args[1..],
                &["bunker", "wallet", "passphrase-file", "noid-rpc-file", "timeout-ms"],
                &["noid-rpc"],
                &["dry-run", "passphrase-stdin"],
            )?;
            let bunker = PathBuf::from(req(&flags, "bunker")?);
            let rpcs = load_rpc_urls(&flags)?;
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            let dry_run = has(&flags, "dry-run");
            let wallet_and_pass = if !dry_run {
                let wpath = PathBuf::from(req(&flags, "wallet")?);
                let wf = WalletFile::load(&wpath)?;
                let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
                Some((wf, pass))
            } else {
                None
            };
            let rep = match &wallet_and_pass {
                Some((wf, pass)) => unlock_bunker(&bunker, &client, Some((wf, pass)), false)?,
                None => unlock_bunker(&bunker, &client, None, true)?,
            };
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown bunker subcommand {other:?}")),
    }
}

fn infer_vault_path_for_contract(contract_path: &Path) -> Option<PathBuf> {
    // Standard layout: <base>/contracts/<vault_id>/<contract>.{escrow,sub}.json
    // Vault lives at either <base>/vaults/<vault_id>.vault.json or <base>/<vault_id>.vault.json.
    let vault_dir = contract_path.parent()?;
    let vault_id = vault_dir.file_name()?.to_str()?;
    let contracts_dir = vault_dir.parent()?;
    if contracts_dir.file_name()?.to_str()? != "contracts" {
        return None;
    }
    let base = contracts_dir.parent()?;
    let cand1 = base.join("vaults").join(format!("{vault_id}.vault.json"));
    if cand1.is_file() {
        return Some(cand1);
    }
    let cand2 = base.join(format!("{vault_id}.vault.json"));
    if cand2.is_file() {
        return Some(cand2);
    }
    None
}

fn load_contract_backup_args(
    flags: &HashMap<String, Vec<String>>,
    contract_path: &Path,
) -> Result<Option<(PathBuf, PathBuf, Passphrase, KdfParams)>, String> {
    let Some(out_str) = opt(flags, "backup-out") else {
        return Ok(None);
    };
    let pf = req(flags, "backup-passphrase-file")?;
    let raw = read_secret_file_0600(&PathBuf::from(pf))?;
    let pass = Passphrase::new(raw.to_string())?;
    let kdf = select_kdf(flags)?;
    let vault_path = match opt(flags, "vault") {
        Some(v) => PathBuf::from(v),
        None => infer_vault_path_for_contract(contract_path).ok_or_else(|| {
            "pass --vault <file> alongside --backup-out when contract is outside standard contracts/<vault_id>/ directory"
                .to_string()
        })?,
    };
    Ok(Some((vault_path, PathBuf::from(out_str), pass, kdf)))
}

fn cmd_escrow(args: &[String]) -> Result<Value, String> {
    let Some(sub) = args.first() else {
        return Err("escrow requires subcommand: create | status | claim | refund".to_string());
    };
    match sub.as_str() {
        "create" => {
            let flags = parse_flags(
                &args[1..],
                &[
                    "escrow",
                    "escrow-id",
                    "memo",
                    "payer-address",
                    "payee-address",
                    "expiry-height",
                    "max-fee-micronoid",
                    "vault",
                    "backup-out",
                    "backup-passphrase-file",
                ],
                &[],
                &["allow-low-occupancy-fee", "fast-kdf"],
            )?;
            let escrow_path = PathBuf::from(req(&flags, "escrow")?);
            let backup_cfg = load_contract_backup_args(&flags, &escrow_path)?;
            let rep = create_escrow_with_backup(
                &CreateEscrowRequest {
                    escrow_path,
                    escrow_id: req(&flags, "escrow-id")?.to_string(),
                    memo: opt(&flags, "memo").unwrap_or("").to_string(),
                    payer_address: req(&flags, "payer-address")?.to_string(),
                    payee_address: req(&flags, "payee-address")?.to_string(),
                    expiry_height: req_u64(&flags, "expiry-height")?,
                    max_fee_micronoid: parse_u64(&flags, "max-fee-micronoid")?
                        .unwrap_or(MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY),
                    allow_low_occupancy_fee: has(&flags, "allow-low-occupancy-fee"),
                },
                backup_cfg
                    .as_ref()
                    .map(|(v, o, p, k)| (v.as_path(), o.as_path(), p, *k)),
            )?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "status" => {
            let flags = parse_flags(
                &args[1..],
                &["escrow", "timeout-ms", "noid-rpc-file"],
                &["noid-rpc"],
                &[],
            )?;
            let escrow = PathBuf::from(req(&flags, "escrow")?);
            let rpcs = load_rpc_urls(&flags)?;
            if rpcs.is_empty() {
                return serde_json::to_value(status_escrow(&escrow, None)?).map_err(|e| e.to_string());
            }
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            serde_json::to_value(status_escrow(&escrow, Some(&client))?).map_err(|e| e.to_string())
        }
        "claim" | "refund" => {
            let flags = parse_flags(
                &args[1..],
                &[
                    "escrow",
                    "wallet",
                    "passphrase-file",
                    "noid-rpc-file",
                    "timeout-ms",
                    "vault",
                    "backup-out",
                    "backup-passphrase-file",
                ],
                &["noid-rpc"],
                &["dry-run", "passphrase-stdin", "fast-kdf"],
            )?;
            let escrow = PathBuf::from(req(&flags, "escrow")?);
            let rpcs = load_rpc_urls(&flags)?;
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            let dry_run = has(&flags, "dry-run");
            let backup_cfg = if !dry_run {
                load_contract_backup_args(&flags, &escrow)?
            } else {
                None
            };
            let wallet_and_pass = if !dry_run {
                let wpath = PathBuf::from(req(&flags, "wallet")?);
                let wf = WalletFile::load(&wpath)?;
                let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
                Some((wf, pass))
            } else {
                None
            };
            let rep = match &wallet_and_pass {
                Some((wf, pass)) => settle_escrow_with_backup(
                    &escrow,
                    &client,
                    sub,
                    Some((wf, pass)),
                    false,
                    backup_cfg
                        .as_ref()
                        .map(|(v, o, p, k)| (v.as_path(), o.as_path(), p, *k)),
                )?,
                None => settle_escrow_with_backup(&escrow, &client, sub, None, true, None)?,
            };
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown escrow subcommand {other:?}")),
    }
}

fn cmd_sub(args: &[String]) -> Result<Value, String> {
    let Some(sub) = args.first() else {
        return Err("sub requires subcommand: create | status | pull | cancel".to_string());
    };
    match sub.as_str() {
        "create" => {
            let flags = parse_flags(
                &args[1..],
                &[
                    "sub",
                    "sub-id",
                    "label",
                    "payer-address",
                    "provider-address",
                    "first-due-height",
                    "period-blocks",
                    "payment-micronoid",
                    "recover-at",
                    "max-fee-micronoid",
                    "vault",
                    "backup-out",
                    "backup-passphrase-file",
                ],
                &[],
                &["allow-low-occupancy-fee", "fast-kdf"],
            )?;
            let sub_path = PathBuf::from(req(&flags, "sub")?);
            let backup_cfg = load_contract_backup_args(&flags, &sub_path)?;
            let rep = create_subscription_with_backup(
                &CreateSubRequest {
                    sub_path,
                    sub_id: req(&flags, "sub-id")?.to_string(),
                    label: opt(&flags, "label").unwrap_or("AI Subscription").to_string(),
                    payer_address: req(&flags, "payer-address")?.to_string(),
                    provider_address: req(&flags, "provider-address")?.to_string(),
                    first_due_height: req_u64(&flags, "first-due-height")?,
                    period_blocks: req_u64(&flags, "period-blocks")?,
                    payment_micronoid: req_u64(&flags, "payment-micronoid")?,
                    recover_at: req_u64(&flags, "recover-at")?,
                    max_fee_micronoid: parse_u64(&flags, "max-fee-micronoid")?
                        .unwrap_or(MIN_CONTINUING_PAYMENT_FEE_MAX_OCCUPANCY),
                    allow_low_occupancy_fee: has(&flags, "allow-low-occupancy-fee"),
                },
                backup_cfg
                    .as_ref()
                    .map(|(v, o, p, k)| (v.as_path(), o.as_path(), p, *k)),
            )?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "status" => {
            let flags = parse_flags(
                &args[1..],
                &["sub", "timeout-ms", "noid-rpc-file"],
                &["noid-rpc"],
                &[],
            )?;
            let sub_path = PathBuf::from(req(&flags, "sub")?);
            let rpcs = load_rpc_urls(&flags)?;
            if rpcs.is_empty() {
                return serde_json::to_value(status_subscription(&sub_path, None)?)
                    .map_err(|e| e.to_string());
            }
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            serde_json::to_value(status_subscription(&sub_path, Some(&client))?)
                .map_err(|e| e.to_string())
        }
        "pull" => {
            let flags = parse_flags(
                &args[1..],
                &[
                    "sub",
                    "wallet",
                    "passphrase-file",
                    "noid-rpc-file",
                    "timeout-ms",
                    "vault",
                    "backup-out",
                    "backup-passphrase-file",
                ],
                &["noid-rpc"],
                &["passphrase-stdin", "fast-kdf"],
            )?;
            let sub_path = PathBuf::from(req(&flags, "sub")?);
            let rpcs = load_rpc_urls(&flags)?;
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            let backup_cfg = load_contract_backup_args(&flags, &sub_path)?;
            let wpath = PathBuf::from(req(&flags, "wallet")?);
            let wf = WalletFile::load(&wpath)?;
            let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
            let rep = pull_subscription_with_backup(
                &sub_path,
                &client,
                (&wf, &pass),
                backup_cfg
                    .as_ref()
                    .map(|(v, o, p, k)| (v.as_path(), o.as_path(), p, *k)),
            )?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "cancel" => {
            let flags = parse_flags(
                &args[1..],
                &[
                    "sub",
                    "wallet",
                    "passphrase-file",
                    "noid-rpc-file",
                    "timeout-ms",
                    "vault",
                    "backup-out",
                    "backup-passphrase-file",
                ],
                &["noid-rpc"],
                &["dry-run", "passphrase-stdin", "fast-kdf"],
            )?;
            let sub_path = PathBuf::from(req(&flags, "sub")?);
            let rpcs = load_rpc_urls(&flags)?;
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            let dry_run = has(&flags, "dry-run");
            let backup_cfg = if !dry_run {
                load_contract_backup_args(&flags, &sub_path)?
            } else {
                None
            };
            let wallet_and_pass = if !dry_run {
                let wpath = PathBuf::from(req(&flags, "wallet")?);
                let wf = WalletFile::load(&wpath)?;
                let pass = read_passphrase(&flags, "passphrase-file", "passphrase-stdin")?;
                Some((wf, pass))
            } else {
                None
            };
            let rep = match &wallet_and_pass {
                Some((wf, pass)) => cancel_subscription_with_backup(
                    &sub_path,
                    &client,
                    Some((wf, pass)),
                    false,
                    backup_cfg
                        .as_ref()
                        .map(|(v, o, p, k)| (v.as_path(), o.as_path(), p, *k)),
                )?,
                None => cancel_subscription_with_backup(&sub_path, &client, None, true, None)?,
            };
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "sync-successor" => {
            let flags = parse_flags(
                &args[1..],
                &["sub", "pull-height", "noid-rpc-file", "timeout-ms"],
                &["noid-rpc"],
                &[],
            )?;
            let sub_path = PathBuf::from(req(&flags, "sub")?);
            let pull_height = req_u64(&flags, "pull-height")?;
            let rpcs = load_rpc_urls(&flags)?;
            let timeout = parse_u64(&flags, "timeout-ms")?
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_RPC_TIMEOUT);
            let client = VaultRpcClient::from_urls(&rpcs, timeout).map_err(|e| e.to_string())?;
            client.preflight().map_err(|e| e.to_string())?;
            let rep = sync_subscription_successor(&sub_path, &client, pull_height)?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown sub subcommand {other:?}")),
    }
}

fn cmd_shards(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(args, &["tip"], &["vault"], &[])?;
    let vaults: Vec<PathBuf> = flags
        .get("vault")
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if vaults.is_empty() {
        return Err("shards requires at least one --vault <file>".into());
    }
    let tip = parse_u64(&flags, "tip")?.unwrap_or(0);
    let summary = inspect_shard_pool(&vaults, tip);
    serde_json::to_value(summary).map_err(|e| e.to_string())
}

fn cmd_simulate_attack(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(
        args,
        &["vault", "amount-micronoid"],
        &[],
        &["trigger-tripwire"],
    )?;
    let vault = PathBuf::from(req(&flags, "vault")?);
    let amount = parse_u64(&flags, "amount-micronoid")?;
    let trip = has(&flags, "trigger-tripwire");
    let rep = simulate_attack(&vault, amount, trip)?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn cmd_smoke_remote(args: &[String]) -> Result<Value, String> {
    let flags = parse_flags(args, &["timeout-ms", "noid-rpc-file"], &["noid-rpc"], &[])?;
    let rpcs = load_rpc_urls(&flags)?;
    if rpcs.len() != 2 {
        return Err("smoke-remote requires exactly two --noid-rpc https:// URLs".into());
    }
    validate_remote_pair(&rpcs[0], &rpcs[1])?;
    let timeout = parse_u64(&flags, "timeout-ms")?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_RPC_TIMEOUT);
    let a = ExecHttpsJsonRpc::new(&rpcs[0], timeout).map_err(|e| e.to_string())?;
    let b = ExecHttpsJsonRpc::new(&rpcs[1], timeout).map_err(|e| e.to_string())?;
    let rep = verify_dual_rpc_consensus(&a, a.host(), &b, b.host(), system_now_unix())
        .map_err(|e| e.to_string())?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}
