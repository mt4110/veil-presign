use crate::canonical::sha256_reader;
use crate::types::{
    HostContext, PreSignEnvelope, PresignError, SubjectKind, VerifyOptions, VerifyReport,
};
use crate::verify::verify_envelope;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedFileInfo {
    pub sha256: [u8; 32],
    pub linux_dev: Option<u64>,
    pub linux_ino: Option<u64>,
    pub mode: Option<u32>,
    pub toctou_mechanism: String,
}

#[derive(Debug, Clone)]
pub struct ExecGateRequest {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub envelope: PreSignEnvelope,
    pub verify_options: VerifyOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecGateOutcome {
    pub verified: VerifyReport,
    pub toctou_mechanism: String,
    pub linux_dev: Option<u64>,
    pub linux_ino: Option<u64>,
    pub exit_code: i32,
}

#[cfg(target_os = "linux")]
fn open_pinned_read_handle(
    path: &Path,
    require_executable: bool,
) -> Result<(File, PinnedFileInfo), PresignError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;

    // Step 1: Pin the exact inode with O_PATH | O_NOFOLLOW | O_CLOEXEC so symlinks are
    // rejected and special files (FIFOs/devices) cannot block open().
    let opath_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                PresignError::UnsafeTarget(format!(
                    "symlink rejected by O_NOFOLLOW: {}",
                    path.display()
                ))
            } else {
                PresignError::Io(e)
            }
        })?;

    let opath_meta = opath_file.metadata()?;
    if !opath_meta.is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }
    let mode = opath_meta.mode();
    if (mode & 0o002) != 0 {
        return Err(PresignError::UnsafeTarget(format!(
            "target is world-writable (mode {:o}): {}",
            mode & 0o7777,
            path.display()
        )));
    }
    if require_executable && (mode & 0o111) == 0 {
        return Err(PresignError::UnsafeTarget(format!(
            "target is not executable (mode {:o}): {}",
            mode & 0o7777,
            path.display()
        )));
    }

    // Step 2: Re-open the pinned inode read-only via /proc/self/fd/<opath_fd>.
    let proc_fd_path = format!("/proc/self/fd/{}", opath_file.as_raw_fd());
    let read_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(&proc_fd_path)?;
    let read_meta = read_file.metadata()?;
    if read_meta.dev() != opath_meta.dev() || read_meta.ino() != opath_meta.ino() {
        return Err(PresignError::UnsafeTarget(
            "pinned inode changed between O_PATH and O_RDONLY open".to_string(),
        ));
    }
    let digest = sha256_reader(&read_file)?;
    let info = PinnedFileInfo {
        sha256: digest,
        linux_dev: Some(read_meta.dev()),
        linux_ino: Some(read_meta.ino()),
        mode: Some(read_meta.mode()),
        toctou_mechanism: "linux_opath_proc_self_fd_exec".to_string(),
    };
    Ok((read_file, info))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_pinned_read_handle(
    path: &Path,
    require_executable: bool,
) -> Result<(File, PinnedFileInfo), PresignError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let lstat = std::fs::symlink_metadata(path)?;
    if lstat.file_type().is_symlink() {
        return Err(PresignError::UnsafeTarget(format!(
            "symlink rejected by exec-gate: {}",
            path.display()
        )));
    }
    if !lstat.is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }

    let read_file = OpenOptions::new().read(true).custom_flags(0).open(path)?;
    let meta = read_file.metadata()?;
    if meta.dev() != lstat.dev() || meta.ino() != lstat.ino() {
        return Err(PresignError::UnsafeTarget(
            "target inode changed between lstat and open".to_string(),
        ));
    }
    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return Err(PresignError::UnsafeTarget(format!(
            "target is world-writable (mode {:o}): {}",
            mode & 0o7777,
            path.display()
        )));
    }
    if require_executable && (mode & 0o111) == 0 {
        return Err(PresignError::UnsafeTarget(format!(
            "target is not executable (mode {:o}): {}",
            mode & 0o7777,
            path.display()
        )));
    }
    let digest = sha256_reader(&read_file)?;
    let info = PinnedFileInfo {
        sha256: digest,
        linux_dev: None,
        linux_ino: None,
        mode: Some(mode),
        toctou_mechanism: "unix_fstat_recheck_no_fexecve".to_string(),
    };
    Ok((read_file, info))
}

#[cfg(not(unix))]
fn open_pinned_read_handle(
    path: &Path,
    _require_executable: bool,
) -> Result<(File, PinnedFileInfo), PresignError> {
    let read_file = File::open(path)?;
    let meta = read_file.metadata()?;
    if !meta.is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }
    let digest = sha256_reader(&read_file)?;
    let info = PinnedFileInfo {
        sha256: digest,
        linux_dev: None,
        linux_ino: None,
        mode: None,
        toctou_mechanism: "portable_open_hash".to_string(),
    };
    Ok((read_file, info))
}

/// Computes a pinned SHA-256 digest and host inode metadata without following symlinks.
pub fn hash_file_pinned(path: &Path) -> Result<PinnedFileInfo, PresignError> {
    let (_file, info) = open_pinned_read_handle(path, false)?;
    Ok(info)
}

/// Fail-closed pre-execution gate: pins the file descriptor, verifies SHA-256 + Ed25519
/// `PreSignEnvelope`, and executes the verified target.
///
/// On Linux, execution runs via `/proc/self/fd/<fd>` referencing the exact verified inode,
/// closing path-swap TOCTOU races without requiring any `unsafe` code.
pub fn exec_verified_command(request: &ExecGateRequest) -> Result<ExecGateOutcome, PresignError> {
    let (pinned_file, info) = open_pinned_read_handle(&request.executable, true)?;

    let mut opts = request.verify_options.clone();
    if opts.expected_subject_kind.is_none() {
        opts.expected_subject_kind = Some(SubjectKind::Binary);
    }
    let mut host_ctx = opts
        .host_context
        .take()
        .unwrap_or_else(HostContext::current_platform);
    if host_ctx.linux_dev.is_none() {
        host_ctx.linux_dev = info.linux_dev;
    }
    if host_ctx.linux_ino.is_none() {
        host_ctx.linux_ino = info.linux_ino;
    }
    opts.host_context = Some(host_ctx);

    let verified = verify_envelope(&request.envelope, &info.sha256, &opts)?;

    #[cfg(target_os = "linux")]
    let status = {
        use std::os::unix::io::AsRawFd;
        use std::os::unix::process::CommandExt;
        let exec_fd_path = format!("/proc/self/fd/{}", pinned_file.as_raw_fd());
        let status = Command::new(&exec_fd_path)
            .arg0(&request.executable)
            .args(&request.args)
            .status()?;
        // Keep `pinned_file` alive until child exits.
        drop(pinned_file);
        status
    };

    #[cfg(all(unix, not(target_os = "linux")))]
    let status = {
        use std::os::unix::fs::MetadataExt;
        let recheck = std::fs::symlink_metadata(&request.executable)?;
        let orig_meta = pinned_file.metadata()?;
        if recheck.file_type().is_symlink()
            || recheck.dev() != orig_meta.dev()
            || recheck.ino() != orig_meta.ino()
        {
            return Err(PresignError::UnsafeTarget(
                "executable inode changed between verification and spawn".to_string(),
            ));
        }
        let status = Command::new(&request.executable)
            .args(&request.args)
            .status()?;
        drop(pinned_file);
        status
    };

    #[cfg(not(unix))]
    let status = {
        let status = Command::new(&request.executable)
            .args(&request.args)
            .status()?;
        drop(pinned_file);
        status
    };

    Ok(ExecGateOutcome {
        verified,
        toctou_mechanism: info.toctou_mechanism,
        linux_dev: info.linux_dev,
        linux_ino: info.linux_ino,
        exit_code: status.code().unwrap_or(128),
    })
}
