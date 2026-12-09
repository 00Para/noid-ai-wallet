//! Parano1d JSON-RPC client (local loopback HTTP + dual-node HTTPS consensus reader).
//!
//! Security properties:
//! - Local mode: plain HTTP/1.1 over `std::net::TcpStream` restricted strictly to loopback
//!   (`127.0.0.1`, `localhost`, `[::1]`) unless `--allow-non-loopback-http` is explicitly used in tests.
//! - Remote mode: strictly requires TWO independent public `https://` hosts (`validate_remote_pair`),
//!   passes the URL to `curl` via `--config -` on stdin so API keys in URL paths/queries NEVER appear
//!   in process arguments (`ps`), disables redirects (`--max-redirs 0`), enforces TLS >= 1.2, and
//!   cross-checks BOTH nodes for:
//!     1. `synced == true`
//!     2. tip height >= pinned checkpoint (`279_370`) & exact checkpoint hash match
//!     3. tip freshness (`now - tip_ts <= 600s`)
//!     4. tip skew `<= 2` blocks
//!     5. identical block hash at `min(tip_a, tip_b)`

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use noid_vault_core::{NOID_CHECKPOINT_HASH, NOID_CHECKPOINT_HEIGHT, NOID_FINALITY_DEPTH};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::fs_hardening::{redact_url, system_now_unix};

pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_RPC_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const NOID_BEHIND_MAX_SECS: u64 = 600;
pub const NOID_FUTURE_SKEW_MAX_SECS: u64 = 120;
pub const NOID_TIP_SKEW_MAX_BLOCKS: u64 = 2;

static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcError {
    /// Failed before any request bytes were sent on the wire.
    NotSent(String),
    /// Transport failure after request may have been sent.
    Transport(String),
    /// Remote node returned a JSON-RPC error object.
    Remote { code: i64, message: String },
    /// Malformed or unexpected JSON response shape.
    Decode(String),
    /// Dual-RPC consensus check failed (disagreement, stale, wrong chain, unsynced).
    Consensus(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(m) => write!(f, "rpc not sent: {m}"),
            Self::Transport(m) => write!(f, "rpc transport error: {m}"),
            Self::Remote { code, message } => write!(f, "rpc error ({code}): {message}"),
            Self::Decode(m) => write!(f, "rpc decode error: {m}"),
            Self::Consensus(m) => write!(f, "dual-rpc consensus error: {m}"),
        }
    }
}

impl std::error::Error for RpcError {}

pub trait NoidRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub synced: bool,
    pub height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeaderInfo {
    pub height: u64,
    pub hash: String,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectInstanceSlot {
    pub slot_index: u32,
    pub creation_id: u64,
    pub amount: u64,
    pub owner: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxStatusInfo {
    pub txid: String,
    pub confirmed: bool,
    pub confirmations: u64,
    pub inclusion_height: Option<u64>,
    pub block_hash: Option<String>,
}

/// Extract lowercase hostname without trailing dot from a URL.
pub fn extract_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, _) = bracketed.split_once(']')?;
        h
    } else {
        authority.split(':').next()?
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost")
}

/// Validate one public `https://` remote Parano1d endpoint (mirrors `noidremote.js`).
pub fn validate_remote_https_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err("remote URL length must be 1..=2048".to_string());
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'\\' || b == b'"' || b == b'#')
    {
        return Err("remote URL contains whitespace, control, quote, fragment, or non-ASCII characters".to_string());
    }
    let rest = raw
        .strip_prefix("https://")
        .ok_or_else(|| "remote Parano1d RPC must use https:// (never plain http://)".to_string())?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("remote URL must not contain userinfo or empty host".to_string());
    }
    let (host_part, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt {
        let port: u16 = p.parse().map_err(|_| "invalid port in remote URL".to_string())?;
        if port == 0 {
            return Err("port out of range".to_string());
        }
    }
    let host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return Err("remote URL must use a public DNS host name".to_string());
    }
    if host.contains(':')
        || host.starts_with('[')
        || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || host.starts_with("0x")
    {
        return Err("remote URL must be a public DNS host name, not an IP literal".to_string());
    }
    let private_suffixes = [
        ".localhost",
        ".local",
        ".localdomain",
        ".internal",
        ".intranet",
        ".lan",
        ".home",
        ".home.arpa",
        ".corp",
        ".private",
    ];
    if host == "localhost" || private_suffixes.iter().any(|s| host.ends_with(s)) {
        return Err("remote URL must be a public host, not localhost or LAN".to_string());
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err("invalid DNS host label in remote URL".to_string());
        }
    }
    // Reject mixed-radix IPv4 forms (e.g. 127.0.0.0x1 or 169.254.169.0xfe) by requiring
    // an alphabetic TLD or valid punycode TLD (xn--...).
    let tld = labels.last().copied().unwrap_or("");
    let valid_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| matches!(b, b'a'..=b'z'));
    let valid_punycode_tld = tld.starts_with("xn--") && tld.len() >= 6;
    if !valid_alpha_tld && !valid_punycode_tld {
        return Err("remote URL must end with a valid public DNS top-level domain".to_string());
    }
    Ok(host)
}

/// Validate a remote dual-RPC pair: two valid public `https://` endpoints on two distinct hosts.
pub fn validate_remote_pair(first: &str, second: &str) -> Result<(String, String), String> {
    let h1 = validate_remote_https_url(first).map_err(|e| format!("first remote node: {e}"))?;
    let h2 = validate_remote_https_url(second).map_err(|e| format!("second remote node: {e}"))?;
    if h1 == h2 {
        return Err("remote mode requires two independent Parano1d hosts (same host provided twice)".to_string());
    }
    Ok((h1, h2))
}

/// Plain HTTP/1.1 JSON-RPC client over `TcpStream` for local loopback Parano1d nodes.
#[derive(Clone, Debug)]
pub struct HttpJsonRpc {
    host: String,
    port: u16,
    path: String,
    timeout: Duration,
}

impl HttpJsonRpc {
    pub fn new(url: &str, timeout: Duration) -> Result<Self, RpcError> {
        if url.is_empty()
            || url.len() > 2048
            || url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\')
        {
            return Err(RpcError::NotSent(
                "local HTTP URL contains whitespace, control, or non-ASCII characters".into(),
            ));
        }
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| RpcError::NotSent("HttpJsonRpc requires http:// loopback URL".into()))?;
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        if authority.contains('@') {
            return Err(RpcError::NotSent("URL userinfo not permitted".into()));
        }
        let (host, port) = if let Some(b) = authority.strip_prefix('[') {
            let (h, after) = b
                .split_once(']')
                .ok_or_else(|| RpcError::NotSent("malformed IPv6 URL".into()))?;
            let p = match after.strip_prefix(':') {
                Some(ps) => ps
                    .parse::<u16>()
                    .map_err(|_| RpcError::NotSent("invalid port".into()))?,
                None => 80,
            };
            (h.to_ascii_lowercase(), p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            let p = ps
                .parse::<u16>()
                .map_err(|_| RpcError::NotSent("invalid port".into()))?;
            (h.to_ascii_lowercase(), p)
        } else {
            (authority.to_ascii_lowercase(), 80)
        };
        if !is_loopback_host(&host) {
            return Err(RpcError::NotSent(
                "plain http:// is restricted to loopback (127.0.0.1 / localhost / ::1); remote nodes require dual https://".into(),
            ));
        }
        Ok(Self {
            host,
            port,
            path,
            timeout,
        })
    }
}

impl NoidRpc for HttpJsonRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| RpcError::NotSent(format!("encode rpc request: {e}")))?;

        let addr_str = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| RpcError::NotSent(format!("resolve loopback: {e}")))?
            .next()
            .ok_or_else(|| RpcError::NotSent("empty loopback resolution".into()))?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, self.timeout)
            .map_err(|e| RpcError::NotSent(format!("connect {}: {e}", addr_str)))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path, self.host, self.port, body.len()
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(&body))
            .and_then(|_| stream.flush())
            .map_err(|e| RpcError::Transport(format!("write rpc request: {e}")))?;

        let mut raw = Vec::new();
        let mut limited = stream.take((MAX_RPC_BODY_BYTES as u64) + 1);
        limited
            .read_to_end(&mut raw)
            .map_err(|e| RpcError::Transport(format!("read rpc response: {e}")))?;
        if raw.len() > MAX_RPC_BODY_BYTES {
            return Err(RpcError::Transport("rpc response exceeded size limit".into()));
        }
        parse_http_json_rpc_response(&raw)
    }
}

fn parse_http_json_rpc_response(raw: &[u8]) -> Result<Value, RpcError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RpcError::Transport("malformed HTTP response (no header boundary)".into()))?;
    let headers = String::from_utf8_lossy(&raw[..sep]);
    let status_line = headers.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RpcError::Transport("invalid HTTP status line".into()))?;
    let is_chunked = headers.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    let body_slice = &raw[sep + 4..];
    let body_bytes = if is_chunked {
        decode_chunked(body_slice)?
    } else {
        body_slice.to_vec()
    };

    let parsed: Value = serde_json::from_slice(&body_bytes)
        .map_err(|e| RpcError::Decode(format!("invalid JSON-RPC body (HTTP {status_code}): {e}")))?;
    extract_rpc_result(parsed, status_code)
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, RpcError> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| RpcError::Transport("truncated chunked header".into()))?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| RpcError::Transport("invalid chunk size UTF-8".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| RpcError::Transport("invalid hex chunk size".into()))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2
            || &input[size..size + 2] != b"\r\n"
            || out.len().saturating_add(size) > MAX_RPC_BODY_BYTES
        {
            return Err(RpcError::Transport("truncated, malformed, or oversized chunk".into()));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn extract_rpc_result(parsed: Value, http_status: u16) -> Result<Value, RpcError> {
    if let Some(err) = parsed.get("error").filter(|v| !v.is_null()) {
        let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        let message = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown rpc error")
            .to_string();
        return Err(RpcError::Remote { code, message });
    }
    if http_status != 200 {
        return Err(RpcError::Transport(format!("HTTP status {http_status}")));
    }
    parsed
        .get("result")
        .cloned()
        .ok_or_else(|| RpcError::Decode("JSON-RPC response missing result field".into()))
}

/// HTTPS JSON-RPC transport backed by system `curl`, passing URL via stdin `--config -`
/// so API keys in URL paths/queries never appear in process arguments (`ps`).
#[derive(Clone, Debug)]
pub struct ExecHttpsJsonRpc {
    url: String,
    host_display: String,
    timeout: Duration,
}

impl ExecHttpsJsonRpc {
    pub fn new(url: &str, timeout: Duration) -> Result<Self, RpcError> {
        let host = validate_remote_https_url(url).map_err(RpcError::NotSent)?;
        Ok(Self {
            url: url.to_string(),
            host_display: host,
            timeout,
        })
    }

    pub fn host(&self) -> &str {
        &self.host_display
    }
}

fn resolve_system_curl() -> &'static str {
    #[cfg(windows)]
    {
        "C:\\Windows\\System32\\curl.exe"
    }
    #[cfg(not(windows))]
    {
        "/usr/bin/curl"
    }
}

impl NoidRpc for ExecHttpsJsonRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| RpcError::NotSent(format!("encode rpc request: {e}")))?;

        let secs = self.timeout.as_secs().max(1);
        let mut child = Command::new(resolve_system_curl())
            .args([
                "-q",
                "--silent",
                "--show-error",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "0",
                "--connect-timeout",
                &secs.to_string(),
                "--max-time",
                &secs.to_string(),
                "--header",
                "Content-Type: application/json",
                "--write-out",
                "\n%{http_code}",
                "--config",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RpcError::NotSent(format!("spawn system curl: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            let escaped_body = body.replace('\\', "\\\\").replace('"', "\\\"");
            let cfg = format!(
                "url = \"{}\"\nrequest = \"POST\"\ndata-raw = \"{}\"\n",
                self.url, escaped_body
            );
            stdin
                .write_all(cfg.as_bytes())
                .map_err(|e| RpcError::NotSent(format!("write curl config: {e}")))?;
        }

        // Stream stdout with strict byte cap to prevent OOM DoS from a malicious remote node.
        let mut raw_out = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout
                .take((MAX_RPC_BODY_BYTES as u64) + 64)
                .read_to_end(&mut raw_out)
                .map_err(|e| RpcError::Transport(format!("read curl stdout: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| RpcError::Transport(format!("wait curl: {e}")))?;
        if !status.success() {
            let code = status.code().unwrap_or(-1);
            let msg = format!(
                "https request to {} failed (curl exit {code})",
                redact_url(&self.url)
            );
            if matches!(code, 6 | 7) {
                return Err(RpcError::NotSent(msg));
            }
            return Err(RpcError::Transport(msg));
        }
        if raw_out.len() > MAX_RPC_BODY_BYTES + 32 {
            return Err(RpcError::Transport("https response exceeded size cap".into()));
        }
        let split_pos = raw_out
            .iter()
            .rposition(|&b| b == b'\n')
            .ok_or_else(|| RpcError::Transport("missing curl status trailer".into()))?;
        let http_code: u16 = std::str::from_utf8(&raw_out[split_pos + 1..])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| RpcError::Transport("invalid curl HTTP status".into()))?;
        let parsed: Value = serde_json::from_slice(&raw_out[..split_pos]).map_err(|e| {
            RpcError::Decode(format!(
                "invalid JSON-RPC from {} (HTTP {http_code}): {e}",
                self.host_display
            ))
        })?;
        extract_rpc_result(parsed, http_code)
    }
}

/// High-level typed Parano1d RPC queries.
pub fn rpc_block_count(rpc: &dyn NoidRpc) -> Result<u64, RpcError> {
    let v = rpc.call("paranoid_blockCount", json!([]))?;
    v.as_u64()
        .ok_or_else(|| RpcError::Decode("paranoid_blockCount: expected u64".into()))
}

pub fn rpc_node_status(rpc: &dyn NoidRpc) -> Result<NodeStatus, RpcError> {
    let v = rpc.call("paranoid_getNodeStatus", json!([]))?;
    let synced = v
        .get("synced")
        .and_then(|x| x.as_bool())
        .ok_or_else(|| RpcError::Decode("paranoid_getNodeStatus: missing bool synced".into()))?;
    let height = v
        .get("height")
        .or_else(|| v.get("block_height"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    Ok(NodeStatus { synced, height })
}

pub fn rpc_block_header(rpc: &dyn NoidRpc, height: u64) -> Result<BlockHeaderInfo, RpcError> {
    let v = rpc.call("paranoid_getBlockHeader", json!([height]))?;
    let hash = v
        .get("hash")
        .and_then(|x| x.as_str())
        .ok_or_else(|| RpcError::Decode("paranoid_getBlockHeader: missing hash".into()))?
        .to_ascii_lowercase();
    let timestamp = v
        .get("timestamp")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| RpcError::Decode("paranoid_getBlockHeader: missing timestamp".into()))?;
    Ok(BlockHeaderInfo {
        height,
        hash,
        timestamp,
    })
}

pub fn rpc_epoch_anchor(rpc: &dyn NoidRpc) -> Result<[u8; 32], RpcError> {
    let v = rpc.call("paranoid_getEpochAnchor", json!([]))?;
    let hex_str = v
        .as_str()
        .or_else(|| v.get("anchor").and_then(|a| a.as_str()))
        .ok_or_else(|| RpcError::Decode("paranoid_getEpochAnchor: expected hex string".into()))?;
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| RpcError::Decode("paranoid_getEpochAnchor: invalid hex".into()))?;
    if bytes.len() != 32 {
        return Err(RpcError::Decode(
            "paranoid_getEpochAnchor: expected 32 bytes".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn rpc_object_instances(
    rpc: &dyn NoidRpc,
    opening_hex: &str,
) -> Result<Vec<ObjectInstanceSlot>, RpcError> {
    // Request up to 64 instances to prevent dust-UTXO pagination hiding.
    let v = rpc.call("paranoid_getObjectInstances", json!([opening_hex, 0, 64]))?;
    let list = v
        .get("instances")
        .or_else(|| v.get("slots"))
        .and_then(|x| x.as_array())
        .or_else(|| v.as_array())
        .ok_or_else(|| RpcError::Decode("paranoid_getObjectInstances: missing array".into()))?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let slot_index_u64 = item
            .get("slot_index")
            .or_else(|| item.get("slot"))
            .and_then(|x| x.as_u64())
            .ok_or_else(|| RpcError::Decode("instance missing slot_index".into()))?;
        let slot_index = u32::try_from(slot_index_u64)
            .map_err(|_| RpcError::Decode("instance slot_index out of u32 range".into()))?;
        let creation_id = item
            .get("creation_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| RpcError::Decode("instance missing creation_id".into()))?;
        let amount = item
            .get("amount")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| RpcError::Decode("instance missing amount".into()))?;
        let owner = item
            .get("owner")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        out.push(ObjectInstanceSlot {
            slot_index,
            creation_id,
            amount,
            owner,
        });
    }
    Ok(out)
}

pub fn rpc_estimate_fee(rpc: &dyn NoidRpc, inputs: u64, outputs: u64) -> Result<u64, RpcError> {
    let v = rpc.call("paranoid_estimateFeeDetailed", json!([inputs, outputs]))?;
    v.get("fee")
        .or_else(|| v.get("total_fee"))
        .or_else(|| v.get("recommended_fee"))
        .and_then(|x| x.as_u64())
        .or_else(|| v.as_u64())
        .ok_or_else(|| RpcError::Decode("paranoid_estimateFeeDetailed: missing fee".into()))
}

pub fn rpc_get_tx(rpc: &dyn NoidRpc, txid: &str) -> Result<Option<TxStatusInfo>, RpcError> {
    match rpc.call("paranoid_getTx", json!([txid])) {
        Ok(Value::Null) => Ok(None),
        Ok(v) => {
            let inclusion_height = v
                .get("block_height")
                .or_else(|| v.get("inclusion_height"))
                .or_else(|| v.get("height"))
                .and_then(|x| x.as_u64());
            let block_hash = v
                .get("block_hash")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase());
            let confirmations = v
                .get("confirmations")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let confirmed = inclusion_height.is_some()
                && (confirmations > 0
                    || v.get("confirmed").and_then(|x| x.as_bool()).unwrap_or(false));
            Ok(Some(TxStatusInfo {
                txid: txid.to_string(),
                confirmed,
                confirmations,
                inclusion_height,
                block_hash,
            }))
        }
        Err(RpcError::Remote { code, .. }) if code == -32004 || code == -5 => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn rpc_submit_tx_intent(rpc: &dyn NoidRpc, intent_hex: &str) -> Result<String, RpcError> {
    let v = rpc.call("paranoid_submitTxIntent", json!([intent_hex]))?;
    v.as_str()
        .or_else(|| v.get("txid").and_then(|x| x.as_str()))
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| RpcError::Decode("paranoid_submitTxIntent: missing txid".into()))
}

/// Check 18-block Parano1d finality strictly from `paranoid_getTx` + current tip.
pub fn is_tx_final(info: &TxStatusInfo, tip_height: u64) -> bool {
    let Some(inc) = info.inclusion_height else {
        return false;
    };
    if !info.confirmed || tip_height < inc {
        return false;
    }
    let depth = tip_height.saturating_sub(inc).saturating_add(1);
    depth >= NOID_FINALITY_DEPTH && info.confirmations >= NOID_FINALITY_DEPTH
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DualRpcCheckReport {
    pub ok: bool,
    pub node_a_host: String,
    pub node_b_host: String,
    pub tip_a: u64,
    pub tip_b: u64,
    pub agreed_height: u64,
    pub agreed_hash: String,
    pub skew_blocks: u64,
    pub checkpoint_verified: bool,
}

/// Verify dual-RPC consensus agreement (synced, pinned checkpoint 279,370, freshness, skew <= 2,
/// and exact hash agreement at `min(tip_a, tip_b)`).
pub fn verify_dual_rpc_consensus(
    rpc_a: &dyn NoidRpc,
    host_a: &str,
    rpc_b: &dyn NoidRpc,
    host_b: &str,
    now_unix: u64,
) -> Result<DualRpcCheckReport, RpcError> {
    let st_a = rpc_node_status(rpc_a)?;
    if !st_a.synced {
        return Err(RpcError::Consensus(format!("node {host_a} is not synced")));
    }
    let st_b = rpc_node_status(rpc_b)?;
    if !st_b.synced {
        return Err(RpcError::Consensus(format!("node {host_b} is not synced")));
    }

    let tip_a = rpc_block_count(rpc_a)?;
    let tip_b = rpc_block_count(rpc_b)?;
    if tip_a < NOID_CHECKPOINT_HEIGHT || tip_b < NOID_CHECKPOINT_HEIGHT {
        return Err(RpcError::Consensus(format!(
            "tip below pinned checkpoint {NOID_CHECKPOINT_HEIGHT} (a={tip_a}, b={tip_b})"
        )));
    }

    let cp_a = rpc_block_header(rpc_a, NOID_CHECKPOINT_HEIGHT)?;
    let cp_b = rpc_block_header(rpc_b, NOID_CHECKPOINT_HEIGHT)?;
    if cp_a.hash != NOID_CHECKPOINT_HASH || cp_b.hash != NOID_CHECKPOINT_HASH {
        return Err(RpcError::Consensus(
            "pinned mainnet checkpoint hash mismatch (wrong chain or eclipse attempt)".into(),
        ));
    }

    let head_a = rpc_block_header(rpc_a, tip_a)?;
    let head_b = rpc_block_header(rpc_b, tip_b)?;
    for (host, head) in [(host_a, &head_a), (host_b, &head_b)] {
        if now_unix > head.timestamp && now_unix - head.timestamp > NOID_BEHIND_MAX_SECS {
            return Err(RpcError::Consensus(format!(
                "node {host} tip is stale ({}s old > {NOID_BEHIND_MAX_SECS}s)",
                now_unix - head.timestamp
            )));
        }
        if head.timestamp > now_unix && head.timestamp - now_unix > NOID_FUTURE_SKEW_MAX_SECS {
            return Err(RpcError::Consensus(format!(
                "node {host} tip timestamp is too far in the future"
            )));
        }
    }

    let skew = tip_a.abs_diff(tip_b);
    if skew > NOID_TIP_SKEW_MAX_BLOCKS {
        return Err(RpcError::Consensus(format!(
            "dual-RPC tip skew {skew} exceeds max {NOID_TIP_SKEW_MAX_BLOCKS}"
        )));
    }

    let agreed_height = tip_a.min(tip_b);
    let agreed_a = if agreed_height == tip_a {
        head_a.hash
    } else {
        rpc_block_header(rpc_a, agreed_height)?.hash
    };
    let agreed_b = if agreed_height == tip_b {
        head_b.hash
    } else {
        rpc_block_header(rpc_b, agreed_height)?.hash
    };
    if agreed_a != agreed_b {
        return Err(RpcError::Consensus(format!(
            "dual-RPC block hash disagreement at height {agreed_height}"
        )));
    }

    Ok(DualRpcCheckReport {
        ok: true,
        node_a_host: host_a.to_string(),
        node_b_host: host_b.to_string(),
        tip_a,
        tip_b,
        agreed_height,
        agreed_hash: agreed_a,
        skew_blocks: skew,
        checkpoint_verified: true,
    })
}

/// Configured RPC client: either a single local loopback node OR a dual-RPC remote HTTPS pair.
pub enum VaultRpcClient {
    Local(HttpJsonRpc),
    DualRemote {
        a: ExecHttpsJsonRpc,
        b: ExecHttpsJsonRpc,
    },
}

impl VaultRpcClient {
    pub fn from_urls(urls: &[String], timeout: Duration) -> Result<Self, RpcError> {
        match urls.len() {
            1 => Ok(Self::Local(HttpJsonRpc::new(&urls[0], timeout)?)),
            2 => {
                validate_remote_pair(&urls[0], &urls[1]).map_err(RpcError::NotSent)?;
                Ok(Self::DualRemote {
                    a: ExecHttpsJsonRpc::new(&urls[0], timeout)?,
                    b: ExecHttpsJsonRpc::new(&urls[1], timeout)?,
                })
            }
            0 => Err(RpcError::NotSent("no --noid-rpc endpoint provided".into())),
            _ => Err(RpcError::NotSent(
                "provide 1 loopback http:// node OR exactly 2 public https:// nodes".into(),
            )),
        }
    }

    /// Run preflight consensus check before reading/mutating in remote dual-RPC mode.
    pub fn preflight(&self) -> Result<Option<DualRpcCheckReport>, RpcError> {
        match self {
            Self::Local(_) => Ok(None),
            Self::DualRemote { a, b } => {
                let rep = verify_dual_rpc_consensus(a, a.host(), b, b.host(), system_now_unix())?;
                Ok(Some(rep))
            }
        }
    }
}

impl NoidRpc for VaultRpcClient {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match self {
            Self::Local(c) => c.call(method, params),
            Self::DualRemote { a, b } => {
                match method {
                    "paranoid_blockCount" => {
                        let ta = rpc_block_count(a)?;
                        let tb = rpc_block_count(b)?;
                        if ta.abs_diff(tb) > NOID_TIP_SKEW_MAX_BLOCKS {
                            return Err(RpcError::Consensus(format!(
                                "dual-RPC blockCount skew {} exceeds max {}",
                                ta.abs_diff(tb),
                                NOID_TIP_SKEW_MAX_BLOCKS
                            )));
                        }
                        Ok(json!(ta.min(tb)))
                    }
                    "paranoid_estimateFeeDetailed" => {
                        let fa = rpc_estimate_fee(a, 1, 2)?;
                        let fb = rpc_estimate_fee(b, 1, 2)?;
                        if fa > fb.saturating_mul(4) || fb > fa.saturating_mul(4) {
                            return Err(RpcError::Consensus(format!(
                                "dual-RPC fee estimate diverged excessively ({fa} vs {fb})"
                            )));
                        }
                        Ok(json!({ "fee": fa.max(fb) }))
                    }
                    "paranoid_getTx" => {
                        let txid = params.get(0).and_then(|v| v.as_str()).unwrap_or("");
                        let ta = rpc_get_tx(a, txid)?;
                        let tb = rpc_get_tx(b, txid)?;
                        match (ta, tb) {
                            (None, None) => Ok(Value::Null),
                            (Some(ia), Some(ib)) => {
                                if ia.confirmed != ib.confirmed
                                    || ia.inclusion_height != ib.inclusion_height
                                    || ia.block_hash != ib.block_hash
                                {
                                    return Err(RpcError::Consensus(format!(
                                        "dual-RPC paranoid_getTx disagreement between {} and {}",
                                        a.host(),
                                        b.host()
                                    )));
                                }
                                Ok(json!({
                                    "confirmed": ia.confirmed,
                                    "block_height": ia.inclusion_height,
                                    "block_hash": ia.block_hash,
                                    "confirmations": ia.confirmations.min(ib.confirmations),
                                }))
                            }
                            _ => Ok(Value::Null),
                        }
                    }
                    "paranoid_getEpochAnchor" | "paranoid_getObjectInstances" => {
                        let ra = a.call(method, params.clone())?;
                        let rb = b.call(method, params)?;
                        if ra != rb {
                            return Err(RpcError::Consensus(format!(
                                "dual-RPC disagreement on {method} between {} and {}",
                                a.host(),
                                b.host()
                            )));
                        }
                        Ok(ra)
                    }
                    "paranoid_submitTxIntent" => {
                        let res = a.call(method, params.clone())?;
                        let _ = b.call(method, params);
                        Ok(res)
                    }
                    _ => a.call(method, params),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_url_validation_matches_noidremote_rules() {
        assert!(validate_remote_https_url("http://node.example.com").is_err());
        assert!(validate_remote_https_url("https://127.0.0.1:8443").is_err());
        assert!(validate_remote_https_url("https://localhost/rpc").is_err());
        assert!(validate_remote_https_url("https://node.local/rpc").is_err());
        assert!(validate_remote_https_url("https://user:pass@node.example.com").is_err());
        assert!(validate_remote_https_url("https://node.example.com/key#frag").is_err());
        assert_eq!(
            validate_remote_https_url("https://rpc-a.parano1d.org/v1/SECRET_KEY").unwrap(),
            "rpc-a.parano1d.org"
        );
        assert!(
            validate_remote_pair("https://rpc-a.parano1d.org/1", "https://rpc-a.parano1d.org/2")
                .is_err()
        );
        assert!(
            validate_remote_pair("https://rpc-a.parano1d.org/1", "https://rpc-b.parano1d.org/2")
                .is_ok()
        );
    }

    #[test]
    fn http_json_rpc_refuses_non_loopback() {
        assert!(HttpJsonRpc::new("http://rpc.example.com:8545", DEFAULT_RPC_TIMEOUT).is_err());
        assert!(HttpJsonRpc::new("http://127.0.0.1:18545", DEFAULT_RPC_TIMEOUT).is_ok());
    }
}
