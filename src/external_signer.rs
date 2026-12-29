use crate::canonical::{
    canonical_signing_bytes, ct_eq_32, decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id,
    DOMAIN_PREFIX,
};
use crate::sign::{build_presign_payload, SignRequest};
use crate::types::{PreSignEnvelope, PresignError, TrustedKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const SIGNER_REQ_SCHEMA_V1: &str = "veil-signer-req-v1";
pub const SIGNER_RES_SCHEMA_V1: &str = "veil-signer-res-v1";
pub const SIGNER_ATTESTATION_REPORT_SCHEMA_V1: &str = "veil-signer-attestation-report-v1";
pub const SIGNER_DOMAIN_V1: &str = "VEIL_PRESIGN_V1";
pub const MAX_SIGNER_RESPONSE_BYTES: usize = 64 * 1024;
pub const DEFAULT_SIGNER_TIMEOUT_MS: u64 = 5000;
pub const MIN_SIGNER_TIMEOUT_MS: u64 = 100;
pub const MAX_SIGNER_TIMEOUT_MS: u64 = 60_000;
pub const MIN_HW_ATTESTATION_BLOB_BYTES: usize = 32;

const SIGNER_ALGORITHM_ED25519: &str = "ed25519";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationTier {
    SwEd25519,
    HwSecureEnclave,
    HwTpm2,
    HwFido2,
}

impl AttestationTier {
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::HwSecureEnclave | Self::HwTpm2 | Self::HwFido2)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SwEd25519 => "sw_ed25519",
            Self::HwSecureEnclave => "hw_secure_enclave",
            Self::HwTpm2 => "hw_tpm2",
            Self::HwFido2 => "hw_fido2",
        }
    }
}

impl fmt::Display for AttestationTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSignerRequest {
    pub schema: String,
    pub key_id: String,
    pub domain: String,
    pub payload_sha256: String,
    pub canonical_message_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSignerResponse {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub attestation_tier: AttestationTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_blob_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSignerAttestationReport {
    pub schema: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub attestation_tier: AttestationTier,
    pub attestation_blob_sha256: Option<String>,
    pub expected_public_key_matched: Option<bool>,
    pub signature_verified: bool,
    pub attestation_verified: bool,
}

/// Cryptographic verifier for hardware attestation evidence (Secure Enclave, TPM 2.0, FIDO2).
/// Implementations must verify that `attestation_blob` chains to a trusted hardware root
/// and cryptographically binds `tier`, `key_id`, `public_key`, `canonical_msg_sha256`,
/// and `ed25519_signature` so attestations cannot be replayed across payloads.
pub trait HardwareAttestationVerifier {
    fn verify_attestation(
        &self,
        tier: AttestationTier,
        key_id: &str,
        public_key: &[u8; 32],
        canonical_msg_sha256: &[u8; 32],
        ed25519_signature: &[u8; 64],
        attestation_blob: &[u8],
    ) -> Result<(), PresignError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalSignerTransport {
    Command { program: PathBuf, args: Vec<String> },
    UnixSocket { path: PathBuf },
}

#[derive(Debug, Clone)]
pub struct ExternalSignOptions {
    pub transport: ExternalSignerTransport,
    pub expected_public_key: Option<TrustedKey>,
    pub require_hw_attestation: bool,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSignOutcome {
    pub envelope: PreSignEnvelope,
    pub attestation_report: ExternalSignerAttestationReport,
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 base64 encoder with `=` padding.
pub fn encode_base64_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(B64_ALPHABET[(b0 >> 2) as usize] as char);
        out.push(B64_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[inline]
fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict RFC 4648 standard base64 decoder.
/// Rejects invalid alphabet characters, whitespace, wrong lengths, misplaced padding,
/// and non-canonical trailing bits.
pub fn decode_base64_strict(input: &str) -> Result<Vec<u8>, PresignError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(PresignError::InvalidField(
            "invalid base64: length must be a multiple of 4".to_string(),
        ));
    }

    let total_chunks = bytes.len() / 4;
    let mut out = Vec::with_capacity((total_chunks * 3).min(MAX_SIGNER_RESPONSE_BYTES));

    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        if chunk[0] == b'=' || chunk[1] == b'=' {
            return Err(PresignError::InvalidField(
                "invalid base64: unexpected padding in leading positions".to_string(),
            ));
        }

        let v0 = decode_b64_char(chunk[0]).ok_or_else(|| {
            PresignError::InvalidField("invalid base64: disallowed character".to_string())
        })?;
        let v1 = decode_b64_char(chunk[1]).ok_or_else(|| {
            PresignError::InvalidField("invalid base64: disallowed character".to_string())
        })?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(PresignError::InvalidField(
                    "invalid base64: malformed padding".to_string(),
                ));
            }
            if (v1 & 0x0f) != 0 {
                return Err(PresignError::InvalidField(
                    "invalid base64: non-canonical trailing bits".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(PresignError::InvalidField(
                    "invalid base64: padding before final quantum".to_string(),
                ));
            }
            let v2 = decode_b64_char(chunk[2]).ok_or_else(|| {
                PresignError::InvalidField("invalid base64: disallowed character".to_string())
            })?;
            if (v2 & 0x03) != 0 {
                return Err(PresignError::InvalidField(
                    "invalid base64: non-canonical trailing bits".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_b64_char(chunk[2]).ok_or_else(|| {
                PresignError::InvalidField("invalid base64: disallowed character".to_string())
            })?;
            let v3 = decode_b64_char(chunk[3]).ok_or_else(|| {
                PresignError::InvalidField("invalid base64: disallowed character".to_string())
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }

    Ok(out)
}

#[inline]
fn decode_hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex_variable(
    input: &str,
    field: &'static str,
) -> Result<Vec<u8>, PresignError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return Err(PresignError::InvalidHex {
            field,
            reason: "unexpected hex length",
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = decode_hex_nibble_lower(pair[0]).ok_or(PresignError::InvalidHex {
            field,
            reason: "non-lowercase-hex character",
        })?;
        let lo = decode_hex_nibble_lower(pair[1]).ok_or(PresignError::InvalidHex {
            field,
            reason: "non-lowercase-hex character",
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, PresignError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    return Err(PresignError::ExternalSigner(format!(
                        "signer message exceeds maximum allowed size of {max_bytes} bytes"
                    )));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(PresignError::Io(e)),
        }
    }
    Ok(out)
}

pub fn validate_signer_timeout_ms(timeout_ms: u64) -> Result<(), PresignError> {
    if !(MIN_SIGNER_TIMEOUT_MS..=MAX_SIGNER_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(PresignError::InvalidField(format!(
            "signer timeout_ms must be within {MIN_SIGNER_TIMEOUT_MS}..={MAX_SIGNER_TIMEOUT_MS}, got {timeout_ms}"
        )));
    }
    Ok(())
}

/// Fail-closed validation of an `ExternalSignerResponse` against the canonical signing bytes,
/// expected `key_id`, optional pinned `TrustedKey`, and hardware attestation policy (without a
/// hardware attestation verifier, all `hw_*` tiers are rejected fail-closed).
pub fn validate_external_signer_response(
    response: &ExternalSignerResponse,
    expected_key_id: &str,
    canonical_msg: &[u8],
    expected_public_key: Option<&TrustedKey>,
    require_hw_attestation: bool,
) -> Result<ExternalSignerAttestationReport, PresignError> {
    validate_external_signer_response_with_verifier(
        response,
        expected_key_id,
        canonical_msg,
        expected_public_key,
        require_hw_attestation,
        None,
    )
}

/// Fail-closed validation of an `ExternalSignerResponse` with an optional cryptographic
/// `HardwareAttestationVerifier`. Any `hw_*` tier requires both a valid >= 32-byte base64
/// attestation blob AND a configured `HardwareAttestationVerifier` that accepts the evidence.
pub fn validate_external_signer_response_with_verifier(
    response: &ExternalSignerResponse,
    expected_key_id: &str,
    canonical_msg: &[u8],
    expected_public_key: Option<&TrustedKey>,
    require_hw_attestation: bool,
    hw_verifier: Option<&dyn HardwareAttestationVerifier>,
) -> Result<ExternalSignerAttestationReport, PresignError> {
    if response.schema != SIGNER_RES_SCHEMA_V1 {
        return Err(PresignError::ExternalSigner(format!(
            "unsupported signer response schema: expected {SIGNER_RES_SCHEMA_V1}, got {}",
            response.schema
        )));
    }
    if response.algorithm != SIGNER_ALGORITHM_ED25519 {
        return Err(PresignError::ExternalSigner(format!(
            "unsupported signer algorithm: expected {SIGNER_ALGORITHM_ED25519}, got {}",
            response.algorithm
        )));
    }
    validate_key_id(&response.key_id)?;
    if response.key_id != expected_key_id {
        return Err(PresignError::ExternalSigner(format!(
            "signer response key_id mismatch: expected {expected_key_id}, got {}",
            response.key_id
        )));
    }

    let pub_bytes = decode_hex_fixed::<32>(&response.public_key_hex, "public_key_hex")?;
    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| PresignError::InvalidKey(format!("invalid Ed25519 verifying key: {e}")))?;

    let expected_public_key_matched = if let Some(expected) = expected_public_key {
        if expected.key_id != expected_key_id {
            return Err(PresignError::UntrustedSigner(format!(
                "expected public key key_id {} does not match requested key_id {}",
                expected.key_id, expected_key_id
            )));
        }
        if !ct_eq_32(verifying_key.as_bytes(), expected.verifying_key.as_bytes()) {
            return Err(PresignError::InvalidKey(
                "external signer public_key_hex does not match expected_public_key".to_string(),
            ));
        }
        Some(true)
    } else {
        None
    };

    let sig_bytes = decode_hex_fixed::<64>(&response.signature_hex, "signature_hex")?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(canonical_msg, &signature)
        .map_err(|_| PresignError::SignatureInvalid)?;
    let canonical_msg_sha256 = sha256_bytes(canonical_msg);

    let (attestation_blob_sha256, attestation_verified) = if response.attestation_tier.is_hardware()
    {
        let b64 = response.attestation_blob_b64.as_deref().ok_or_else(|| {
            PresignError::AttestationPolicyViolation(format!(
                "hardware attestation tier {} requires attestation_blob_b64",
                response.attestation_tier
            ))
        })?;
        let decoded = decode_base64_strict(b64).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid hardware attestation_blob_b64: {e}"
            ))
        })?;
        if decoded.len() < MIN_HW_ATTESTATION_BLOB_BYTES {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "hardware attestation_blob_b64 decoded length {} is below minimum {MIN_HW_ATTESTATION_BLOB_BYTES} bytes",
                decoded.len()
            )));
        }
        let verifier = hw_verifier.ok_or_else(|| {
            PresignError::AttestationPolicyViolation(
                "hardware attestation tier requires a configured hardware attestation verifier/trust root"
                    .to_string(),
            )
        })?;
        verifier.verify_attestation(
            response.attestation_tier,
            &response.key_id,
            verifying_key.as_bytes(),
            &canonical_msg_sha256,
            &sig_bytes,
            &decoded,
        )?;
        (Some(encode_hex(&sha256_bytes(&decoded))), true)
    } else {
        if response.attestation_blob_b64.is_some() {
            return Err(PresignError::AttestationPolicyViolation(
                "software attestation tier sw_ed25519 must not include attestation_blob_b64"
                    .to_string(),
            ));
        }
        if require_hw_attestation || hw_verifier.is_some() {
            return Err(PresignError::AttestationPolicyViolation(
                "hardware attestation required, but signer reported sw_ed25519".to_string(),
            ));
        }
        (None, true)
    };

    Ok(ExternalSignerAttestationReport {
        schema: SIGNER_ATTESTATION_REPORT_SCHEMA_V1.to_string(),
        key_id: response.key_id.clone(),
        public_key_hex: response.public_key_hex.clone(),
        attestation_tier: response.attestation_tier,
        attestation_blob_sha256,
        expected_public_key_matched,
        signature_verified: true,
        attestation_verified,
    })
}

fn remaining_budget(deadline: Instant, timeout_ms: u64) -> Result<Duration, PresignError> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(rem) if !rem.is_zero() => Ok(rem),
        _ => Err(PresignError::ExternalSignerTimeout { timeout_ms }),
    }
}

const MAX_INFLIGHT_COMMAND_SIGNERS: usize = 4;
static INFLIGHT_COMMAND_SIGNERS: AtomicUsize = AtomicUsize::new(0);

struct InflightSlotGuard {
    counter: &'static AtomicUsize,
}

impl InflightSlotGuard {
    fn try_acquire(
        counter: &'static AtomicUsize,
        limit: usize,
        label: &'static str,
    ) -> Result<Self, PresignError> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return Err(PresignError::ExternalSigner(format!(
                    "too many stalled {label} workers in flight; refusing to leak threads/descriptors"
                )));
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self { counter }),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for InflightSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

fn invoke_command_signer(
    program: &PathBuf,
    args: &[String],
    request_json: &[u8],
    timeout_ms: u64,
) -> Result<ExternalSignerResponse, PresignError> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let io_slot = Arc::new(InflightSlotGuard::try_acquire(
        &INFLIGHT_COMMAND_SIGNERS,
        MAX_INFLIGHT_COMMAND_SIGNERS,
        "command signer I/O",
    )?);

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            PresignError::ExternalSigner(format!(
                "failed to spawn external signer {}: {e}",
                program.display()
            ))
        })?;

    let mut stdin = child.stdin.take().ok_or_else(|| {
        PresignError::ExternalSigner("failed to capture signer stdin".to_string())
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        PresignError::ExternalSigner("failed to capture signer stdout".to_string())
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        PresignError::ExternalSigner("failed to capture signer stderr".to_string())
    })?;

    let (stdin_tx, stdin_rx) = mpsc::channel();
    let req_owned = request_json.to_vec();
    let stdin_slot = Arc::clone(&io_slot);
    thread::spawn(move || {
        let _slot = stdin_slot;
        let res = stdin
            .write_all(&req_owned)
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush());
        drop(stdin);
        let _ = stdin_tx.send(res);
    });

    let (stdout_tx, stdout_rx) = mpsc::channel();
    let stdout_slot = Arc::clone(&io_slot);
    thread::spawn(move || {
        let _slot = stdout_slot;
        let res = read_bounded(stdout, MAX_SIGNER_RESPONSE_BYTES);
        let _ = stdout_tx.send(res);
    });

    let (stderr_tx, stderr_rx) = mpsc::channel();
    let stderr_slot = Arc::clone(&io_slot);
    thread::spawn(move || {
        let _slot = stderr_slot;
        let mut captured = Vec::new();
        let mut buf = [0u8; 1024];
        let mut reader = stderr;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if captured.len() < 4096 {
                        let take = (4096 - captured.len()).min(n);
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = stderr_tx.send(String::from_utf8_lossy(&captured).trim().to_string());
    });
    // Slot stays held until all three I/O workers finish and drop their pipe descriptors.
    drop(io_slot);

    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Do not join I/O helper threads on timeout: a forked descendant
                    // may still hold inherited pipe file descriptors open.
                    return Err(PresignError::ExternalSignerTimeout { timeout_ms });
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
    };

    let rem = remaining_budget(deadline, timeout_ms)?;
    match stdin_rx.recv_timeout(rem) {
        Ok(Ok(())) => {}
        Ok(Err(e)) if e.kind() == ErrorKind::BrokenPipe => {}
        Ok(Err(e)) => {
            return Err(PresignError::ExternalSigner(format!(
                "failed writing request to signer stdin: {e}"
            )));
        }
        Err(RecvTimeoutError::Timeout) => {
            return Err(PresignError::ExternalSignerTimeout { timeout_ms });
        }
        Err(RecvTimeoutError::Disconnected) => {
            return Err(PresignError::ExternalSigner(
                "signer stdin writer thread terminated unexpectedly".to_string(),
            ));
        }
    }

    let rem = remaining_budget(deadline, timeout_ms)?;
    let stdout_bytes = match stdout_rx.recv_timeout(rem) {
        Ok(res) => res?,
        Err(RecvTimeoutError::Timeout) => {
            return Err(PresignError::ExternalSignerTimeout { timeout_ms });
        }
        Err(RecvTimeoutError::Disconnected) => {
            return Err(PresignError::ExternalSigner(
                "signer stdout reader thread terminated unexpectedly".to_string(),
            ));
        }
    };

    let rem = remaining_budget(deadline, timeout_ms)?;
    let stderr_text = match stderr_rx.recv_timeout(rem) {
        Ok(text) => text,
        Err(RecvTimeoutError::Timeout) => {
            return Err(PresignError::ExternalSignerTimeout { timeout_ms });
        }
        Err(RecvTimeoutError::Disconnected) => String::new(),
    };

    if !status.success() {
        let detail = if stderr_text.is_empty() {
            format!("external signer exited with status {status}")
        } else {
            format!("external signer exited with status {status}: {stderr_text}")
        };
        return Err(PresignError::ExternalSigner(detail));
    }

    let response: ExternalSignerResponse = serde_json::from_slice(&stdout_bytes)?;
    Ok(response)
}

#[cfg(unix)]
const MAX_INFLIGHT_UNIX_CONNECTS: usize = 4;

#[cfg(unix)]
static INFLIGHT_UNIX_CONNECTS: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
fn invoke_unix_socket_signer(
    path: &PathBuf,
    request_json: &[u8],
    timeout_ms: u64,
) -> Result<ExternalSignerResponse, PresignError> {
    use std::fs;
    use std::net::Shutdown;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    let meta = fs::symlink_metadata(path).map_err(|e| {
        PresignError::UnsafeTarget(format!(
            "cannot inspect signer socket {}: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(PresignError::UnsafeTarget(format!(
            "signer socket must not be a symlink: {}",
            path.display()
        )));
    }
    if !meta.file_type().is_socket() {
        return Err(PresignError::UnsafeTarget(format!(
            "signer socket path is not a Unix domain socket: {}",
            path.display()
        )));
    }

    let slot_guard = InflightSlotGuard::try_acquire(
        &INFLIGHT_UNIX_CONNECTS,
        MAX_INFLIGHT_UNIX_CONNECTS,
        "unix socket connect",
    )?;
    let (conn_tx, conn_rx) = mpsc::channel();
    let path_owned = path.clone();
    thread::spawn(move || {
        let _slot_guard = slot_guard;
        let res = UnixStream::connect(&path_owned);
        if let Err(send_err) = conn_tx.send(res) {
            // Caller already timed out and dropped conn_rx; explicitly drop the connected
            // UnixStream (if any) so the file descriptor is closed immediately.
            drop(send_err.0);
        }
    });

    let rem = remaining_budget(deadline, timeout_ms)?;
    let mut stream = match conn_rx.recv_timeout(rem) {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(PresignError::Io(e)),
        Err(RecvTimeoutError::Timeout) => {
            return Err(PresignError::ExternalSignerTimeout { timeout_ms });
        }
        Err(RecvTimeoutError::Disconnected) => {
            return Err(PresignError::ExternalSigner(
                "unix socket connect helper thread terminated unexpectedly".to_string(),
            ));
        }
    };

    let rem = remaining_budget(deadline, timeout_ms)?;
    stream.set_write_timeout(Some(rem))?;
    stream.set_read_timeout(Some(rem))?;

    let mut payload = Vec::with_capacity(request_json.len() + 1);
    payload.extend_from_slice(request_json);
    payload.push(b'\n');

    // Use nonblocking mode for the request write loop so a single large `write()` cannot
    // stall inside the kernel against a slow trickle reader resetting SO_SNDTIMEO.
    stream.set_nonblocking(true)?;
    let mut written = 0usize;
    while written < payload.len() {
        let remaining = remaining_budget(deadline, timeout_ms)?;
        match stream.write(&payload[written..]) {
            Ok(0) => {
                return Err(PresignError::ExternalSigner(
                    "unix socket closed before request write completed".to_string(),
                ));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(e) => return Err(PresignError::Io(e)),
        }
    }

    stream.set_nonblocking(false)?;
    let rem = remaining_budget(deadline, timeout_ms)?;
    let _ = stream.set_write_timeout(Some(rem));
    if let Err(e) = stream.flush() {
        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
            return Err(PresignError::ExternalSignerTimeout { timeout_ms });
        }
        return Err(PresignError::Io(e));
    }
    stream.shutdown(Shutdown::Write)?;

    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = remaining_budget(deadline, timeout_ms)?;
        // Best-effort tighten the kernel read timeout to the remaining budget.
        // On macOS/BSD, setsockopt(SO_RCVTIMEO) returns EINVAL once the peer has
        // already closed the Unix socket even when unread response bytes remain buffered.
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_SIGNER_RESPONSE_BYTES {
                    return Err(PresignError::ExternalSigner(format!(
                        "signer response exceeds maximum allowed size of {MAX_SIGNER_RESPONSE_BYTES} bytes"
                    )));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(PresignError::ExternalSignerTimeout { timeout_ms });
            }
            Err(e) => return Err(PresignError::Io(e)),
        }
    }

    let response: ExternalSignerResponse = serde_json::from_slice(&out)?;
    Ok(response)
}

#[cfg(not(unix))]
fn invoke_unix_socket_signer(
    _path: &PathBuf,
    _request_json: &[u8],
    _timeout_ms: u64,
) -> Result<ExternalSignerResponse, PresignError> {
    Err(PresignError::ExternalSigner(
        "Unix domain socket signer transport is only supported on Unix".to_string(),
    ))
}

/// Sign a `SignRequest` using an isolated external signer (command or Unix domain socket)
/// and fail closed on any schema, key, signature, timeout, size, or attestation mismatch.
pub fn sign_payload_external(
    request: &SignRequest,
    options: &ExternalSignOptions,
) -> Result<ExternalSignOutcome, PresignError> {
    sign_payload_external_with_verifier(request, options, None)
}

/// Sign a `SignRequest` using an isolated external signer with an optional
/// `HardwareAttestationVerifier` for authenticating `hw_*` attestation evidence.
pub fn sign_payload_external_with_verifier(
    request: &SignRequest,
    options: &ExternalSignOptions,
    hw_verifier: Option<&dyn HardwareAttestationVerifier>,
) -> Result<ExternalSignOutcome, PresignError> {
    validate_signer_timeout_ms(options.timeout_ms)?;
    let payload = build_presign_payload(request)?;
    let canonical_msg = canonical_signing_bytes(&payload)?;

    let signer_req = ExternalSignerRequest {
        schema: SIGNER_REQ_SCHEMA_V1.to_string(),
        key_id: payload.signer_key_id.clone(),
        domain: SIGNER_DOMAIN_V1.to_string(),
        payload_sha256: encode_hex(&sha256_bytes(&canonical_msg)),
        canonical_message_hex: encode_hex(&canonical_msg),
    };
    let request_json = serde_json::to_vec(&signer_req)?;

    let response = match &options.transport {
        ExternalSignerTransport::Command { program, args } => {
            invoke_command_signer(program, args, &request_json, options.timeout_ms)?
        }
        ExternalSignerTransport::UnixSocket { path } => {
            invoke_unix_socket_signer(path, &request_json, options.timeout_ms)?
        }
    };

    let attestation_report = validate_external_signer_response_with_verifier(
        &response,
        &payload.signer_key_id,
        &canonical_msg,
        options.expected_public_key.as_ref(),
        options.require_hw_attestation,
        hw_verifier,
    )?;

    let envelope = PreSignEnvelope {
        schema_version: payload.schema_version,
        subject_kind: payload.subject_kind,
        subject_sha256: payload.subject_sha256,
        target_layers: payload.target_layers,
        host_binding: payload.host_binding,
        monotonic_epoch: payload.monotonic_epoch,
        issued_at_unix: payload.issued_at_unix,
        expires_at_unix: payload.expires_at_unix,
        signer_key_id: payload.signer_key_id,
        cosign_bundle_sha256: payload.cosign_bundle_sha256,
        signature_hex: response.signature_hex,
    };

    Ok(ExternalSignOutcome {
        envelope,
        attestation_report,
    })
}

/// Software reference external signer handler for `veil-presign signer-stdio`.
/// Validates the incoming `ExternalSignerRequest` strictly before signing with `signing_key`.
pub fn handle_stdio_signer_request(
    raw_req: &[u8],
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<ExternalSignerResponse, PresignError> {
    if raw_req.len() > MAX_SIGNER_RESPONSE_BYTES {
        return Err(PresignError::ExternalSigner(format!(
            "signer request exceeds maximum allowed size of {MAX_SIGNER_RESPONSE_BYTES} bytes"
        )));
    }
    validate_key_id(key_id)?;

    let req: ExternalSignerRequest = serde_json::from_slice(raw_req)?;
    if req.schema != SIGNER_REQ_SCHEMA_V1 {
        return Err(PresignError::ExternalSigner(format!(
            "unsupported signer request schema: expected {SIGNER_REQ_SCHEMA_V1}, got {}",
            req.schema
        )));
    }
    if req.domain != SIGNER_DOMAIN_V1 {
        return Err(PresignError::ExternalSigner(format!(
            "unsupported signer request domain: expected {SIGNER_DOMAIN_V1}, got {}",
            req.domain
        )));
    }
    validate_key_id(&req.key_id)?;
    if req.key_id != key_id {
        return Err(PresignError::ExternalSigner(format!(
            "signer request key_id mismatch: expected {key_id}, got {}",
            req.key_id
        )));
    }

    let canonical_message =
        decode_hex_variable(&req.canonical_message_hex, "canonical_message_hex")?;
    if !canonical_message.starts_with(DOMAIN_PREFIX) {
        return Err(PresignError::ExternalSigner(
            "canonical_message does not start with VEIL_PRESIGN_V1 domain prefix".to_string(),
        ));
    }

    let expected_sha256 = decode_hex_fixed::<32>(&req.payload_sha256, "payload_sha256")?;
    let actual_sha256 = sha256_bytes(&canonical_message);
    if !ct_eq_32(&expected_sha256, &actual_sha256) {
        return Err(PresignError::ExternalSigner(
            "payload_sha256 does not match canonical_message_hex".to_string(),
        ));
    }

    let signature = signing_key.sign(&canonical_message);
    Ok(ExternalSignerResponse {
        schema: SIGNER_RES_SCHEMA_V1.to_string(),
        algorithm: SIGNER_ALGORITHM_ED25519.to_string(),
        key_id: key_id.to_string(),
        public_key_hex: encode_hex(signing_key.verifying_key().as_bytes()),
        signature_hex: encode_hex(&signature.to_bytes()),
        attestation_tier: AttestationTier::SwEd25519,
        attestation_blob_b64: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::generate_keypair;

    fn encode_b64(input: &[u8]) -> String {
        encode_base64_standard(input)
    }

    #[test]
    fn base64_strict_roundtrip_and_rejects_malformed() {
        assert_eq!(decode_base64_strict("").unwrap(), b"");
        for len in 1..=64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let encoded = encode_b64(&data);
            assert_eq!(decode_base64_strict(&encoded).unwrap(), data);
        }

        // Wrong length
        assert!(decode_base64_strict("abc").is_err());
        // Invalid alphabet / URL-safe / whitespace
        assert!(decode_base64_strict("ab-c").is_err());
        assert!(decode_base64_strict("ab_c").is_err());
        assert!(decode_base64_strict("ab c").is_err());
        // Misplaced padding
        assert!(decode_base64_strict("====").is_err());
        assert!(decode_base64_strict("A===").is_err());
        assert!(decode_base64_strict("AA=A").is_err());
        assert!(decode_base64_strict("AA==AAAA").is_err());
        // Non-canonical trailing bits:
        // "AB==" has v1=1 (low 4 bits non-zero)
        assert!(decode_base64_strict("AB==").is_err());
        // "AAB=" has v2=1 (low 2 bits non-zero)
        assert!(decode_base64_strict("AAB=").is_err());
    }

    #[test]
    fn nc_c1_1_forged_hardware_attestation_rejected() {
        let kp = generate_keypair("hw-key-1").unwrap();
        let msg = b"VEIL_PRESIGN_V1\n{\"test\":true}";
        let sig = kp.signing_key.sign(msg);
        let pub_hex = encode_hex(kp.verifying_key.as_bytes());
        let sig_hex = encode_hex(&sig.to_bytes());

        for tier in [
            AttestationTier::HwSecureEnclave,
            AttestationTier::HwTpm2,
            AttestationTier::HwFido2,
        ] {
            assert!(tier.is_hardware());

            // Missing blob
            let resp_none = ExternalSignerResponse {
                schema: SIGNER_RES_SCHEMA_V1.to_string(),
                algorithm: "ed25519".to_string(),
                key_id: kp.key_id.clone(),
                public_key_hex: pub_hex.clone(),
                signature_hex: sig_hex.clone(),
                attestation_tier: tier,
                attestation_blob_b64: None,
            };
            assert!(matches!(
                validate_external_signer_response(&resp_none, &kp.key_id, msg, None, true),
                Err(PresignError::AttestationPolicyViolation(_))
            ));

            // Empty blob
            let mut resp_empty = resp_none.clone();
            resp_empty.attestation_blob_b64 = Some(String::new());
            assert!(matches!(
                validate_external_signer_response(&resp_empty, &kp.key_id, msg, None, true),
                Err(PresignError::AttestationPolicyViolation(_))
            ));

            // Invalid base64
            let mut resp_bad_b64 = resp_none.clone();
            resp_bad_b64.attestation_blob_b64 = Some("not-valid-base64!!!".to_string());
            assert!(matches!(
                validate_external_signer_response(&resp_bad_b64, &kp.key_id, msg, None, true),
                Err(PresignError::AttestationPolicyViolation(_))
            ));

            // Too-short blob (31 bytes < 32 minimum)
            let mut resp_short = resp_none.clone();
            resp_short.attestation_blob_b64 = Some(encode_b64(&[0x42u8; 31]));
            assert!(matches!(
                validate_external_signer_response(&resp_short, &kp.key_id, msg, None, true),
                Err(PresignError::AttestationPolicyViolation(_))
            ));

            // Valid 32-byte blob WITHOUT a configured HardwareAttestationVerifier must still fail closed!
            let mut resp_unverified = resp_none;
            resp_unverified.attestation_blob_b64 = Some(encode_b64(&[0x42u8; 32]));
            assert!(matches!(
                validate_external_signer_response(&resp_unverified, &kp.key_id, msg, None, true),
                Err(PresignError::AttestationPolicyViolation(_))
            ));
            assert!(matches!(
                validate_external_signer_response(&resp_unverified, &kp.key_id, msg, None, false),
                Err(PresignError::AttestationPolicyViolation(_))
            ));
        }
    }

    #[test]
    fn hw_attestation_verifier_authenticates_bound_blob_and_rejects_mismatched_key() {
        struct BindingHashVerifier;

        impl BindingHashVerifier {
            fn expected_blob(
                tier: AttestationTier,
                key_id: &str,
                public_key: &[u8; 32],
                canonical_msg_sha256: &[u8; 32],
                ed25519_signature: &[u8; 64],
            ) -> [u8; 32] {
                let mut input = Vec::new();
                input.extend_from_slice(tier.as_str().as_bytes());
                input.push(b':');
                input.extend_from_slice(key_id.as_bytes());
                input.push(b':');
                input.extend_from_slice(public_key);
                input.extend_from_slice(canonical_msg_sha256);
                input.extend_from_slice(ed25519_signature);
                sha256_bytes(&input)
            }
        }

        impl HardwareAttestationVerifier for BindingHashVerifier {
            fn verify_attestation(
                &self,
                tier: AttestationTier,
                key_id: &str,
                public_key: &[u8; 32],
                canonical_msg_sha256: &[u8; 32],
                ed25519_signature: &[u8; 64],
                attestation_blob: &[u8],
            ) -> Result<(), PresignError> {
                if attestation_blob.len() != 32 {
                    return Err(PresignError::AttestationPolicyViolation(
                        "unexpected attestation blob length".to_string(),
                    ));
                }
                let expected = Self::expected_blob(
                    tier,
                    key_id,
                    public_key,
                    canonical_msg_sha256,
                    ed25519_signature,
                );
                let actual: [u8; 32] = attestation_blob.try_into().expect("checked 32 bytes");
                if !ct_eq_32(&expected, &actual) {
                    return Err(PresignError::AttestationPolicyViolation(
                        "attestation blob does not bind tier, key_id, public_key, and payload"
                            .to_string(),
                    ));
                }
                Ok(())
            }
        }

        let verifier = BindingHashVerifier;
        let kp = generate_keypair("hw-verified-key-1").unwrap();
        let other_kp = generate_keypair("hw-verified-key-1").unwrap();
        let msg = b"VEIL_PRESIGN_V1\n{\"test\":true}";
        let msg_sha = sha256_bytes(msg);
        let sig = kp.signing_key.sign(msg);
        let sig_bytes = sig.to_bytes();
        let tier = AttestationTier::HwSecureEnclave;

        let valid_blob = BindingHashVerifier::expected_blob(
            tier,
            &kp.key_id,
            kp.verifying_key.as_bytes(),
            &msg_sha,
            &sig_bytes,
        );
        let valid_resp = ExternalSignerResponse {
            schema: SIGNER_RES_SCHEMA_V1.to_string(),
            algorithm: "ed25519".to_string(),
            key_id: kp.key_id.clone(),
            public_key_hex: encode_hex(kp.verifying_key.as_bytes()),
            signature_hex: encode_hex(&sig_bytes),
            attestation_tier: tier,
            attestation_blob_b64: Some(encode_b64(&valid_blob)),
        };

        let report = validate_external_signer_response_with_verifier(
            &valid_resp,
            &kp.key_id,
            msg,
            None,
            true,
            Some(&verifier),
        )
        .unwrap();
        assert_eq!(report.attestation_tier, tier);
        assert!(report.signature_verified);
        assert!(report.attestation_verified);
        assert_eq!(
            report.attestation_blob_sha256,
            Some(encode_hex(&sha256_bytes(&valid_blob)))
        );

        // Configuring a hw_verifier must reject sw_ed25519 even if require_hw_attestation=false.
        let sw_resp = ExternalSignerResponse {
            attestation_tier: AttestationTier::SwEd25519,
            attestation_blob_b64: None,
            ..valid_resp.clone()
        };
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &sw_resp,
                &kp.key_id,
                msg,
                None,
                false,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // Replaying the valid blob onto a different payload signed by the SAME Ed25519 key must fail.
        let msg2 = b"VEIL_PRESIGN_V1\n{\"test\":false}";
        let sig2 = kp.signing_key.sign(msg2);
        let replay_resp = ExternalSignerResponse {
            signature_hex: encode_hex(&sig2.to_bytes()),
            ..valid_resp.clone()
        };
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &replay_resp,
                &kp.key_id,
                msg2,
                None,
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // Blob bound to a different public key must be rejected fail-closed.
        let wrong_key_blob = BindingHashVerifier::expected_blob(
            tier,
            &kp.key_id,
            other_kp.verifying_key.as_bytes(),
            &msg_sha,
            &sig_bytes,
        );
        let mut mismatched_resp = valid_resp;
        mismatched_resp.attestation_blob_b64 = Some(encode_b64(&wrong_key_blob));
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &mismatched_resp,
                &kp.key_id,
                msg,
                None,
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));
    }

    #[test]
    fn nc_c1_2_require_hw_attestation_rejects_sw_tier_and_sw_rejects_blob() {
        let kp = generate_keypair("sw-key-1").unwrap();
        let msg = b"VEIL_PRESIGN_V1\n{\"test\":true}";
        let sig = kp.signing_key.sign(msg);
        let resp = ExternalSignerResponse {
            schema: SIGNER_RES_SCHEMA_V1.to_string(),
            algorithm: "ed25519".to_string(),
            key_id: kp.key_id.clone(),
            public_key_hex: encode_hex(kp.verifying_key.as_bytes()),
            signature_hex: encode_hex(&sig.to_bytes()),
            attestation_tier: AttestationTier::SwEd25519,
            attestation_blob_b64: None,
        };

        assert!(!AttestationTier::SwEd25519.is_hardware());
        assert!(matches!(
            validate_external_signer_response(&resp, &kp.key_id, msg, None, true),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // Software tier with bogus blob must be rejected even when require_hw_attestation = false.
        let mut resp_bogus = resp;
        resp_bogus.attestation_blob_b64 = Some(encode_b64(&[0x11u8; 32]));
        assert!(matches!(
            validate_external_signer_response(&resp_bogus, &kp.key_id, msg, None, false),
            Err(PresignError::AttestationPolicyViolation(_))
        ));
    }

    #[test]
    fn nc_c1_3_bad_signature_or_mismatched_expected_public_key_rejected() {
        let kp1 = generate_keypair("signer-1").unwrap();
        let kp2 = generate_keypair("signer-1").unwrap();
        let msg = b"VEIL_PRESIGN_V1\n{\"test\":true}";
        let sig1 = kp1.signing_key.sign(msg);

        let resp = ExternalSignerResponse {
            schema: SIGNER_RES_SCHEMA_V1.to_string(),
            algorithm: "ed25519".to_string(),
            key_id: kp1.key_id.clone(),
            public_key_hex: encode_hex(kp1.verifying_key.as_bytes()),
            signature_hex: encode_hex(&sig1.to_bytes()),
            attestation_tier: AttestationTier::SwEd25519,
            attestation_blob_b64: None,
        };

        // Mismatched expected public key
        let wrong_expected = TrustedKey {
            key_id: kp2.key_id.clone(),
            verifying_key: kp2.verifying_key,
        };
        assert!(matches!(
            validate_external_signer_response(
                &resp,
                &kp1.key_id,
                msg,
                Some(&wrong_expected),
                false
            ),
            Err(PresignError::InvalidKey(_))
        ));

        // Bad signature
        let mut bad_sig_resp = resp;
        bad_sig_resp.signature_hex = "00".repeat(64);
        assert!(matches!(
            validate_external_signer_response(&bad_sig_resp, &kp1.key_id, msg, None, false),
            Err(PresignError::SignatureInvalid)
        ));
    }

    #[test]
    fn nc_c1_5_stdio_handler_rejects_tampered_sha256_and_wrong_domain() {
        let kp = generate_keypair("stdio-key-1").unwrap();
        let msg = b"VEIL_PRESIGN_V1\n{\"test\":1}";
        let valid_req = ExternalSignerRequest {
            schema: SIGNER_REQ_SCHEMA_V1.to_string(),
            key_id: kp.key_id.clone(),
            domain: SIGNER_DOMAIN_V1.to_string(),
            payload_sha256: encode_hex(&sha256_bytes(msg)),
            canonical_message_hex: encode_hex(msg),
        };
        let valid_raw = serde_json::to_vec(&valid_req).unwrap();
        let res = handle_stdio_signer_request(&valid_raw, &kp.key_id, &kp.signing_key).unwrap();
        assert_eq!(res.attestation_tier, AttestationTier::SwEd25519);
        assert!(res.attestation_blob_b64.is_none());

        // Tampered payload_sha256
        let mut bad_hash_req = valid_req.clone();
        bad_hash_req.payload_sha256 = "ff".repeat(32);
        let bad_hash_raw = serde_json::to_vec(&bad_hash_req).unwrap();
        assert!(matches!(
            handle_stdio_signer_request(&bad_hash_raw, &kp.key_id, &kp.signing_key),
            Err(PresignError::ExternalSigner(_))
        ));

        // Wrong domain prefix inside canonical_message_hex
        let wrong_prefix_msg = b"WRONG_DOMAIN\n{\"test\":1}";
        let wrong_prefix_req = ExternalSignerRequest {
            schema: SIGNER_REQ_SCHEMA_V1.to_string(),
            key_id: kp.key_id.clone(),
            domain: SIGNER_DOMAIN_V1.to_string(),
            payload_sha256: encode_hex(&sha256_bytes(wrong_prefix_msg)),
            canonical_message_hex: encode_hex(wrong_prefix_msg),
        };
        let wrong_prefix_raw = serde_json::to_vec(&wrong_prefix_req).unwrap();
        assert!(matches!(
            handle_stdio_signer_request(&wrong_prefix_raw, &kp.key_id, &kp.signing_key),
            Err(PresignError::ExternalSigner(_))
        ));

        // Wrong domain field
        let mut bad_domain_req = valid_req;
        bad_domain_req.domain = "OTHER_DOMAIN".to_string();
        let bad_domain_raw = serde_json::to_vec(&bad_domain_req).unwrap();
        assert!(matches!(
            handle_stdio_signer_request(&bad_domain_raw, &kp.key_id, &kp.signing_key),
            Err(PresignError::ExternalSigner(_))
        ));
    }

    #[test]
    fn nc_c1_6_unknown_json_field_and_oversized_payload_rejected() {
        let kp = generate_keypair("strict-key-1").unwrap();
        let msg = b"VEIL_PRESIGN_V1\n{\"test\":1}";
        let raw_unknown_req = format!(
            "{{\"schema\":\"{SIGNER_REQ_SCHEMA_V1}\",\"key_id\":\"strict-key-1\",\"domain\":\"{SIGNER_DOMAIN_V1}\",\"payload_sha256\":\"{}\",\"canonical_message_hex\":\"{}\",\"extra\":1}}",
            encode_hex(&sha256_bytes(msg)),
            encode_hex(msg),
        );
        assert!(matches!(
            handle_stdio_signer_request(raw_unknown_req.as_bytes(), &kp.key_id, &kp.signing_key),
            Err(PresignError::Json(_))
        ));

        // Unknown JSON field in ExternalSignerResponse
        let raw_unknown_res = format!(
            "{{\"schema\":\"{SIGNER_RES_SCHEMA_V1}\",\"algorithm\":\"ed25519\",\"key_id\":\"strict-key-1\",\"public_key_hex\":\"{}\",\"signature_hex\":\"{}\",\"attestation_tier\":\"sw_ed25519\",\"smuggled\":true}}",
            "00".repeat(32),
            "00".repeat(64),
        );
        assert!(serde_json::from_str::<ExternalSignerResponse>(&raw_unknown_res).is_err());

        // Oversized read_bounded (> 64 KiB)
        let oversized = vec![b'a'; MAX_SIGNER_RESPONSE_BYTES + 1];
        assert!(matches!(
            read_bounded(&oversized[..], MAX_SIGNER_RESPONSE_BYTES),
            Err(PresignError::ExternalSigner(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_connect_slot_guard_bounds_inflight_and_releases_on_drop() {
        static TEST_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

        let mut guards = Vec::new();
        for _ in 0..MAX_INFLIGHT_UNIX_CONNECTS {
            guards.push(
                InflightSlotGuard::try_acquire(
                    &TEST_INFLIGHT,
                    MAX_INFLIGHT_UNIX_CONNECTS,
                    "unix socket connect",
                )
                .unwrap(),
            );
        }
        assert_eq!(
            TEST_INFLIGHT.load(Ordering::Acquire),
            MAX_INFLIGHT_UNIX_CONNECTS
        );

        // Exceeding MAX_INFLIGHT_UNIX_CONNECTS must fail closed.
        assert!(matches!(
            InflightSlotGuard::try_acquire(
                &TEST_INFLIGHT,
                MAX_INFLIGHT_UNIX_CONNECTS,
                "unix socket connect"
            ),
            Err(PresignError::ExternalSigner(_))
        ));

        // Dropping one guard releases a slot for subsequent acquisition.
        guards.pop();
        assert_eq!(
            TEST_INFLIGHT.load(Ordering::Acquire),
            MAX_INFLIGHT_UNIX_CONNECTS - 1
        );
        let reacquired = InflightSlotGuard::try_acquire(
            &TEST_INFLIGHT,
            MAX_INFLIGHT_UNIX_CONNECTS,
            "unix socket connect",
        )
        .unwrap();
        drop(reacquired);
        drop(guards);
        assert_eq!(TEST_INFLIGHT.load(Ordering::Acquire), 0);
    }

    #[test]
    fn command_io_slot_guard_bounds_inflight_and_releases_when_all_workers_finish() {
        static TEST_CMD_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

        let mut slots = Vec::new();
        for _ in 0..MAX_INFLIGHT_COMMAND_SIGNERS {
            let slot = Arc::new(
                InflightSlotGuard::try_acquire(
                    &TEST_CMD_INFLIGHT,
                    MAX_INFLIGHT_COMMAND_SIGNERS,
                    "command signer I/O",
                )
                .unwrap(),
            );
            let w1 = Arc::clone(&slot);
            let w2 = Arc::clone(&slot);
            drop(slot);
            slots.push((w1, w2));
        }
        assert_eq!(
            TEST_CMD_INFLIGHT.load(Ordering::Acquire),
            MAX_INFLIGHT_COMMAND_SIGNERS
        );
        assert!(matches!(
            InflightSlotGuard::try_acquire(
                &TEST_CMD_INFLIGHT,
                MAX_INFLIGHT_COMMAND_SIGNERS,
                "command signer I/O"
            ),
            Err(PresignError::ExternalSigner(_))
        ));

        // Dropping only one worker keeps the slot held until the last worker exits.
        let (w1, w2) = slots.pop().unwrap();
        drop(w1);
        assert_eq!(
            TEST_CMD_INFLIGHT.load(Ordering::Acquire),
            MAX_INFLIGHT_COMMAND_SIGNERS
        );
        drop(w2);
        assert_eq!(
            TEST_CMD_INFLIGHT.load(Ordering::Acquire),
            MAX_INFLIGHT_COMMAND_SIGNERS - 1
        );
        drop(slots);
        assert_eq!(TEST_CMD_INFLIGHT.load(Ordering::Acquire), 0);
    }

    #[cfg(unix)]
    #[test]
    fn slow_socket_reader_enforces_total_write_deadline() {
        use std::os::unix::net::UnixListener;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("slow-reader.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let srv_handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let mut one = [0u8; 1];
            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
                match stream.read(&mut one) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        continue
                    }
                    Err(_) => break,
                }
            }
        });

        let large_payload = vec![b'x'; 512 * 1024];
        let start = Instant::now();
        let err = invoke_unix_socket_signer(&sock_path, &large_payload, 150).unwrap_err();
        let elapsed = start.elapsed();

        let _ = stop_tx.send(());
        srv_handle.join().unwrap();

        assert!(
            matches!(err, PresignError::ExternalSignerTimeout { timeout_ms: 150 }),
            "expected timeout error on slow socket reader, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "partial write loop exceeded total deadline budget: {elapsed:?}"
        );
    }
}
