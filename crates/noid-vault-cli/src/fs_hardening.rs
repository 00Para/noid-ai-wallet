//! Hardened file I/O, `0600` atomic writes, TOCTOU-safe reads, and cross-platform exclusive `VaultLock`.
//!
//! Security invariants:
//! - Uses real `libc::O_NOFOLLOW`, `libc::geteuid`, and `libc::flock` on all Unix platforms
//!   (macOS, Linux x86_64, Linux aarch64/ARM — zero hardcoded arch-dependent flag constants).
//! - Uses `std::fs::File::try_lock()` on non-Unix (Windows) for genuine OS-enforced exclusive locks.
//! - Creates private directories directly with mode `0700` via `DirBuilderExt::mode`.
//! - Rejects symlinks, hardlinks (`nlink > 1`), group/other permissions (`mode & 0o077 != 0`),
//!   and wrong Unix UID on secret/state files.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

pub const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;
pub const MAX_STDIN_BYTES: usize = 128 * 1024;

pub fn system_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

pub fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Ensure a directory exists with owner-only `0700` permissions on Unix (no 0755 creation window).
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|e| format!("create private directory {}: {e}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("stat directory {}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("{} is not a regular directory", dir.display()));
        }
        // Only tighten permissions if we own the directory (e.g. skip /tmp root).
        use std::os::unix::fs::MetadataExt;
        if meta.uid() == unix_geteuid() && (meta.mode() & 0o077) != 0 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

/// Open a regular file safely (no symlinks via `libc::O_NOFOLLOW`, no hardlinks, optional strict `0600`)
/// and read up to `max_bytes`.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    require_owner_only: bool,
) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!(
                "{}: refused hardlinked file (nlink={})",
                path.display(),
                meta.nlink()
            ));
        }
        if require_owner_only {
            let mode = meta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "{}: permissions {:04o} allow group/other access; expected 0600",
                    path.display(),
                    mode
                ));
            }
            let euid = unix_geteuid();
            if meta.uid() != euid {
                return Err(format!(
                    "{}: owner uid {} does not match current user {}",
                    path.display(),
                    meta.uid(),
                    euid
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = require_owner_only;
    }

    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{}: size {} exceeds limit {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }

    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = std::io::Read::by_ref(&mut file).take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{}: file grew beyond limit {} bytes during read",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

/// Open a regular file safely (no symlinks via `O_NOFOLLOW`, no hardlinks, optional strict `0600`)
/// and read at most the trailing `max_tail_bytes`. Returns `(bytes, was_truncated)`.
pub fn read_regular_file_tail_bounded(
    path: &Path,
    max_tail_bytes: usize,
    require_owner_only: bool,
) -> Result<(Vec<u8>, bool), String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!(
                "{}: refused hardlinked file (nlink={})",
                path.display(),
                meta.nlink()
            ));
        }
        if require_owner_only {
            let mode = meta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "{}: permissions {:04o} allow group/other access; expected 0600",
                    path.display(),
                    mode
                ));
            }
            let euid = unix_geteuid();
            if meta.uid() != euid {
                return Err(format!(
                    "{}: owner uid {} does not match current user {}",
                    path.display(),
                    meta.uid(),
                    euid
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = require_owner_only;
    }

    let len = meta.len();
    let max_u64 = max_tail_bytes as u64;
    let truncated = len > max_u64;
    if truncated {
        file.seek(SeekFrom::Start(len - max_u64))
            .map_err(|e| format!("seek {}: {e}", path.display()))?;
    }
    let mut buf = Vec::with_capacity((len.min(max_u64)) as usize);
    let mut limited = std::io::Read::by_ref(&mut file).take(max_u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read tail {}: {e}", path.display()))?;
    Ok((buf, truncated))
}

/// Read a secret/passphrase file strictly enforcing `0600`, no symlinks, no hardlinks, owner UID,
/// consuming bytes into a `Zeroizing<String>` without leaving an unzeroized `Vec<u8>` copy.
pub fn read_secret_file_0600(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = read_regular_file_bounded(path, MAX_SECRET_FILE_BYTES, true)?;
    let mut s = Zeroizing::new(
        String::from_utf8(raw)
            .map_err(|_| format!("{}: secret file is not valid UTF-8", path.display()))?,
    );
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    if s.is_empty() {
        return Err(format!("{}: secret file is empty", path.display()));
    }
    Ok(s)
}

/// Read stdin up to `MAX_STDIN_BYTES` into a zeroizing buffer without unzeroized intermediate copies.
pub fn read_stdin_bounded() -> Result<Zeroizing<String>, String> {
    let mut buf = Vec::new();
    let mut stdin = std::io::stdin().take((MAX_STDIN_BYTES as u64) + 1);
    stdin
        .read_to_end(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > MAX_STDIN_BYTES {
        zeroize::Zeroize::zeroize(&mut buf);
        return Err(format!("stdin exceeds {MAX_STDIN_BYTES} byte limit"));
    }
    let s = String::from_utf8(buf).map_err(|_| "stdin is not valid UTF-8".to_string())?;
    Ok(Zeroizing::new(s))
}

/// Atomically write `data` to `path` with mode `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW` temp file,
/// `fsync`, rename, `sync_dir`). If `no_overwrite` is true, refuses to overwrite an existing file.
pub fn write_atomic_0600(path: &Path, data: &[u8], no_overwrite: bool) -> Result<(), String> {
    let parent = parent_dir(path);
    ensure_private_dir(&parent)?;
    if no_overwrite && fs::symlink_metadata(path).is_ok() {
        return Err(format!("refusing to overwrite existing {}", path.display()));
    }

    let mut rand = [0u8; 12];
    getrandom::getrandom(&mut rand).map_err(|e| format!("getrandom: {e}"))?;
    let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid target filename {}", path.display()))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp {}: {e}", tmp_path.display()))?;

    let write_res = (|| -> Result<(), String> {
        f.write_all(data)
            .map_err(|e| format!("write temp {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp {}: {e}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(f);

    if no_overwrite {
        #[cfg(unix)]
        {
            match fs::hard_link(&tmp_path, path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                    sync_dir(&parent)?;
                    return Ok(());
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("create {} (no overwrite): {e}", path.display()));
                }
            }
        }
        #[cfg(not(unix))]
        {
            if path.exists() {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("refusing to overwrite existing {}", path.display()));
            }
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    sync_dir(&parent)?;
    Ok(())
}

/// Append a single line to a `0600` regular file (`O_NOFOLLOW`, `fsync`), refusing symlinks,
/// hardlinks, or bad permissions.
pub fn append_line_0600(path: &Path, line: &str) -> Result<(), String> {
    if line.contains('\n') || line.contains('\r') {
        return Err("append_line_0600: line must not contain CR/LF".to_string());
    }
    let parent = parent_dir(path);
    ensure_private_dir(&parent)?;

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open append {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!("{}: hardlinked log refused", path.display()));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "{}: log mode {:04o} is too permissive (expected 0600)",
                path.display(),
                meta.mode() & 0o777
            ));
        }
        if meta.uid() != unix_geteuid() {
            return Err(format!("{}: log owner uid mismatch", path.display()));
        }
    }
    f.write_all(line.as_bytes())
        .and_then(|_| f.write_all(b"\n"))
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("append {}: {e}", path.display()))?;
    sync_dir(&parent)?;
    Ok(())
}

/// Exclusive lock guarding concurrent mutations to a vault shard.
pub struct VaultLock {
    _file: File,
    path: PathBuf,
}

impl VaultLock {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn lock_path_for(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

pub fn lock_vault_file(vault_path: &Path, wait: Duration) -> Result<VaultLock, String> {
    let lock_path = lock_path_for(vault_path);
    let parent = parent_dir(&lock_path);
    ensure_private_dir(&parent)?;

    let deadline = Instant::now() + wait;
    loop {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::io::AsRawFd;

            let fmeta = file
                .metadata()
                .map_err(|e| format!("fstat lock {}: {e}", lock_path.display()))?;
            if !fmeta.is_file() || fmeta.nlink() > 1 {
                return Err(format!("{}: invalid lock file type/links", lock_path.display()));
            }
            if (fmeta.mode() & 0o077) != 0 || fmeta.uid() != unix_geteuid() {
                return Err(format!(
                    "{}: insecure lock permissions or owner",
                    lock_path.display()
                ));
            }

            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                let lmeta = fs::symlink_metadata(&lock_path)
                    .map_err(|e| format!("lstat lock {}: {e}", lock_path.display()))?;
                if lmeta.file_type().is_symlink()
                    || lmeta.dev() != fmeta.dev()
                    || lmeta.ino() != fmeta.ino()
                    || lmeta.nlink() != 1
                {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "{}: lock inode changed while acquiring",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                return Ok(VaultLock {
                    _file: file,
                    path: lock_path,
                });
            }

            if Instant::now() >= deadline {
                return Err(format!(
                    "vault shard is busy (timed out waiting for lock {})",
                    lock_path.display()
                ));
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        #[cfg(not(unix))]
        {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(VaultLock {
                        _file: file,
                        path: lock_path,
                    });
                }
                Err(_) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "vault shard is busy (timed out waiting for lock {})",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
            }
        }
    }
}

/// Redact a URL so API keys in paths/queries/userinfo never leak into logs or error messages.
pub fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or(authority);
        if host.is_empty() {
            return "<redacted-url>".to_string();
        }
        format!("{scheme}://{host}/<redacted>")
    } else {
        "<redacted-url>".to_string()
    }
}

/// Validate a fixed-length canonical lowercase hex string.
pub fn validate_canonical_lower_hex(
    label: &str,
    s: &str,
    expected_bytes: usize,
) -> Result<Vec<u8>, String> {
    if s.len() != expected_bytes * 2 {
        return Err(format!(
            "{label}: expected {} hex chars, got {}",
            expected_bytes * 2,
            s.len()
        ));
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("{label}: must be canonical lowercase hex"));
    }
    hex::decode(s).map_err(|e| format!("{label}: invalid hex: {e}"))
}

/// Validate a variable-length canonical lowercase hex string.
pub fn validate_canonical_lower_hex_var(
    label: &str,
    s: &str,
    min_bytes: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || s.len() < min_bytes * 2 || s.len() > max_bytes * 2 {
        return Err(format!("{label}: invalid hex length"));
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("{label}: must be canonical lowercase hex"));
    }
    hex::decode(s).map_err(|e| format!("{label}: invalid hex: {e}"))
}

#[cfg(unix)]
fn unix_geteuid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_read_0600_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("secret.txt");
        write_atomic_0600(&p, b"top-secret\n", true).unwrap();
        assert!(write_atomic_0600(&p, b"overwrite", true).is_err());
        let got = read_secret_file_0600(&p).unwrap();
        assert_eq!(got.as_str(), "top-secret");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_and_permissive_mode() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.txt");
        write_atomic_0600(&real, b"abc", true).unwrap();

        let link = dir.path().join("link.txt");
        symlink(&real, &link).unwrap();
        assert!(read_secret_file_0600(&link).is_err());

        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret_file_0600(&real).is_err());
    }

    #[test]
    fn vault_lock_blocks_second_holder() {
        let dir = tempfile::tempdir().unwrap();
        let v = dir.path().join("agent.vault.json");
        let _guard = lock_vault_file(&v, Duration::from_secs(1)).unwrap();
        let second = lock_vault_file(&v, Duration::from_millis(120));
        assert!(second.is_err());
    }

    #[test]
    fn redact_url_strips_api_keys_and_userinfo() {
        assert_eq!(
            redact_url("https://user:pass@node.example.com:8443/v1/SECRET_KEY?token=abc"),
            "https://node.example.com:8443/<redacted>"
        );
    }
}
