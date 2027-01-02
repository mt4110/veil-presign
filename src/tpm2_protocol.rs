#![forbid(unsafe_code)]
//! Pure-Rust TCG TPM 2.0 Library Specification (Part 2 & Part 3) command framing,
//! response parsing, `TPMS_ATTEST` Quote + SHA-256 PCR verification, and tiered
//! transports (`Lv 63`, `#![forbid(unsafe_code)]`, zero extra dependencies).

use crate::canonical::{ct_eq_32, decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id};
use crate::linux_hw_rot::LINUX_HW_PUBLIC_KEY_SCHEMA_V1;
use crate::rotation::{read_bounded_regular_string, write_atomic_regular_file};
use crate::types::{PresignError, TrustedKey};
use ed25519_dalek::{Signature as Ed25519Signature, SigningKey as Ed25519SigningKey};
use p256::ecdsa::{
    signature::{Signer as P256Signer, Verifier as P256Verifier},
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

pub const MAX_TPM2_FRAME_BYTES: usize = 4096;
pub const TPM2_HEADER_BYTES: usize = 10;
pub const TPM2_PCR_COUNT: usize = 24;
pub const TPM2_SHA256_DIGEST_BYTES: usize = 32;
pub const DEFAULT_TPM2_SOCKET_TIMEOUT_MS: u64 = 2000;
pub const MIN_TPM2_SOCKET_TIMEOUT_MS: u64 = 100;
pub const MAX_TPM2_SOCKET_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_TPMRM_DEVICE_PATH: &str = "/dev/tpmrm0";

pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
pub const TPM_ST_CREATION: u16 = 0x8021;

pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
pub const TPM_RC_FAILURE: u32 = 0x0000_0101;
pub const TPM_RC_COMMAND_CODE: u32 = 0x0000_0143;
pub const TPM_RC_VALUE: u32 = 0x0000_0084;
pub const TPM_RC_HANDLE: u32 = 0x0000_008B;
pub const TPM_RC_SIZE: u32 = 0x0000_0095;

pub const TPM2_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const TPM2_CC_QUOTE: u32 = 0x0000_0158;
pub const TPM2_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const TPM2_CC_READ_PUBLIC: u32 = 0x0000_0173;
pub const TPM2_CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const TPM2_CC_PCR_READ: u32 = 0x0000_017E;

#[allow(non_upper_case_globals)]
pub const TPM2_CC_CreatePrimary: u32 = TPM2_CC_CREATE_PRIMARY;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_Quote: u32 = TPM2_CC_QUOTE;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_FlushContext: u32 = TPM2_CC_FLUSH_CONTEXT;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_ReadPublic: u32 = TPM2_CC_READ_PUBLIC;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_GetCapability: u32 = TPM2_CC_GET_CAPABILITY;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_PCR_Read: u32 = TPM2_CC_PCR_READ;

pub const TPM_CAP_HANDLES: u32 = 0x0000_0001;
pub const TPM_CAP_PCRS: u32 = 0x0000_0005;
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;

pub const TPM_PT_FIXED: u32 = 0x0000_0100;
pub const TPM_PT_FAMILY_INDICATOR: u32 = 0x0000_0100;
pub const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
pub const TPM_PT_FIRMWARE_VERSION_1: u32 = 0x0000_010B;
pub const TPM_PT_FIRMWARE_VERSION_2: u32 = 0x0000_010C;

pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_ECDSA: u16 = 0x0018;
pub const TPM_ALG_ECC: u16 = 0x0023;
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
pub const TPM_RH_NULL: u32 = 0x4000_0007;
pub const TPM_RS_PW: u32 = 0x4000_0009;

pub const TPM_HT_TRANSIENT_MIN: u32 = 0x8000_0000;
pub const TPM_HT_TRANSIENT_MAX: u32 = 0x80FF_FFFF;
pub const TPM_HT_PERSISTENT_MIN: u32 = 0x8100_0000;
pub const TPM_HT_PERSISTENT_MAX: u32 = 0x81FF_FFFF;
pub const DEFAULT_TPM2_PERSISTENT_AK_HANDLE: u32 = 0x8101_0001;

/// Mandatory TCG TPM 2.0 Part 2 `TPMA_OBJECT` bits for a non-duplicable restricted signing AK.
pub const TPMA_OBJECT_FIXED_TPM: u32 = 0x0000_0002;
pub const TPMA_OBJECT_FIXED_PARENT: u32 = 0x0000_0010;
pub const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
pub const TPMA_OBJECT_USER_WITH_AUTH: u32 = 0x0000_0040;
pub const TPMA_OBJECT_RESTRICTED: u32 = 0x0001_0000;
pub const TPMA_OBJECT_DECRYPT: u32 = 0x0002_0000;
pub const TPMA_OBJECT_SIGN_ENCRYPT: u32 = 0x0004_0000;
pub const MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES: u32 = TPMA_OBJECT_FIXED_TPM
    | TPMA_OBJECT_FIXED_PARENT
    | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
    | TPMA_OBJECT_RESTRICTED
    | TPMA_OBJECT_SIGN_ENCRYPT;

/// Restricted, fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, sign_encrypt.
pub const DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES: u32 = 0x0005_0072;

pub const TPM2_QUOTE_ATTESTATION_SCHEMA_V1: &str = "veil-tpm2-quote-attest-v1";
pub const TPM2_PUBLIC_KEY_SCHEMA_V1: &str = "veil-tpm2-pubkey-v1";
pub const TPM2_PCR_BASELINE_SCHEMA_V1: &str = "veil-presign.tpm2-pcr-baseline.v1";
pub const TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1: &str = "veil-presign.tpm2-pcr-planned-update.v1";
pub const TPM2_PCR_UPDATE_DOMAIN_V1: &[u8] = b"VEIL_PRESIGN_TPM2_PCR_UPDATE_V1\0";
pub const MAX_PCR_UPDATE_TTL_SECS: u64 = 86_400;
pub const MAX_PCR_UPDATE_REASON_LEN: usize = 256;
pub const MAX_TPM2_FILE_BYTES: u64 = 32 * 1024;
pub const MAX_TPM2B_NAME_BYTES: usize = 68;
pub const MAX_TPM2B_EXTRA_DATA_BYTES: usize = 64;
pub const MAX_CAPABILITY_PROPERTIES: u32 = 64;

/// Explicit hardware attestation evidence provenance tier.
/// Prevents conflating physical TPM 2.0 silicon, an isolated `swtpm` socket process,
/// and the in-process pure-Rust protocol reference device.
///
/// Strict numeric rank ordering: lower rank = stronger hardware assurance
/// (`Tier1PhysicalHardware = 1 < Tier2IsolatedEmulator = 2 < Tier3SoftwareReference = 3`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTier {
    Tier1PhysicalHardware = 1,
    Tier2IsolatedEmulator = 2,
    Tier3SoftwareReference = 3,
}

impl EvidenceTier {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1PhysicalHardware => "tier1_physical_hardware",
            Self::Tier2IsolatedEmulator => "tier2_isolated_emulator",
            Self::Tier3SoftwareReference => "tier3_software_reference",
        }
    }

    pub const fn is_physical_hardware(self) -> bool {
        matches!(self, Self::Tier1PhysicalHardware)
    }
}

impl std::str::FromStr for EvidenceTier {
    type Err = PresignError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tier1_physical_hardware" | "tier1" => Ok(Self::Tier1PhysicalHardware),
            "tier2_isolated_emulator" | "tier2" => Ok(Self::Tier2IsolatedEmulator),
            "tier3_software_reference" | "tier3" => Ok(Self::Tier3SoftwareReference),
            _ => Err(PresignError::InvalidField(format!(
                "unsupported evidence_tier '{s}': expected tier1_physical_hardware, tier2_isolated_emulator, or tier3_software_reference"
            ))),
        }
    }
}

impl fmt::Display for EvidenceTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn validate_uncompressed_p256_sec1(
    sec1: &[u8; 65],
) -> Result<P256VerifyingKey, PresignError> {
    if sec1[0] != 0x04 {
        return Err(PresignError::InvalidKey(
            "P-256 public key must be uncompressed SEC1 (0x04 prefix)".to_owned(),
        ));
    }
    P256VerifyingKey::from_sec1_bytes(sec1)
        .map_err(|e| PresignError::InvalidKey(format!("invalid NIST P-256 verifying key: {e}")))
}

pub fn validate_persistent_handle(handle: u32) -> Result<u32, PresignError> {
    if !(TPM_HT_PERSISTENT_MIN..=TPM_HT_PERSISTENT_MAX).contains(&handle) {
        return Err(PresignError::InvalidField(format!(
            "TPM2 persistent handle 0x{handle:08x} outside 0x{TPM_HT_PERSISTENT_MIN:08x}..=0x{TPM_HT_PERSISTENT_MAX:08x}"
        )));
    }
    Ok(handle)
}

pub fn validate_transient_handle(handle: u32) -> Result<u32, PresignError> {
    if !(TPM_HT_TRANSIENT_MIN..=TPM_HT_TRANSIENT_MAX).contains(&handle) {
        return Err(PresignError::InvalidField(
            "TPM2 transient handle outside 0x80000000..=0x80ffffff".to_owned(),
        ));
    }
    Ok(handle)
}

pub fn validate_sign_handle(handle: u32) -> Result<u32, PresignError> {
    if (TPM_HT_PERSISTENT_MIN..=TPM_HT_PERSISTENT_MAX).contains(&handle)
        || (TPM_HT_TRANSIENT_MIN..=TPM_HT_TRANSIENT_MAX).contains(&handle)
    {
        return Ok(handle);
    }
    Err(PresignError::InvalidField(
        "TPM2 sign handle outside transient (0x80000000..=0x80ffffff) and persistent (0x81000000..=0x81ffffff) ranges"
            .to_owned(),
    ))
}

/// Pure allowlist of NV-safe TCG TPM 2.0 command codes permitted over `/dev/tpmrm[0-9]+`.
///
/// Explicitly forbids all NV storage mutation, handle persistence (`EvictControl`),
/// hierarchy auth changes, `Clear`, `Shutdown`, and PCR extension commands.
pub const fn is_nv_safe_tpm2_command(command_code: u32) -> bool {
    matches!(
        command_code,
        TPM2_CC_GET_CAPABILITY
            | TPM2_CC_PCR_READ
            | TPM2_CC_READ_PUBLIC
            | TPM2_CC_CREATE_PRIMARY
            | TPM2_CC_QUOTE
            | TPM2_CC_FLUSH_CONTEXT
    )
}

/// Transient primary key hierarchy selection for NV-safe `TPM2_CreatePrimary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tpm2TransientHierarchy {
    Null,
    Owner,
}

impl Tpm2TransientHierarchy {
    pub const fn handle(self) -> u32 {
        match self {
            Self::Null => TPM_RH_NULL,
            Self::Owner => TPM_RH_OWNER,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Owner => "owner",
        }
    }
}

impl fmt::Display for Tpm2TransientHierarchy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Tpm2TransientHierarchy {
    type Err = PresignError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "null" => Ok(Self::Null),
            "owner" => Ok(Self::Owner),
            other => Err(PresignError::InvalidField(format!(
                "unsupported TPM2 transient hierarchy '{other}' (expected 'null' or 'owner')"
            ))),
        }
    }
}

fn validate_transient_primary_hierarchy(hierarchy: u32) -> Result<u32, PresignError> {
    if hierarchy != TPM_RH_NULL && hierarchy != TPM_RH_OWNER {
        return Err(PresignError::InvalidField(format!(
            "TPM2_CreatePrimary hierarchy 0x{hierarchy:08x} forbidden (only TPM_RH_NULL 0x{TPM_RH_NULL:08x} or TPM_RH_OWNER 0x{TPM_RH_OWNER:08x} permitted)"
        )));
    }
    Ok(hierarchy)
}

/// Left-zero-pad a 1..=32 byte big-endian TPM2 ECC coordinate or ECDSA scalar to 32 bytes.
/// Real TPM 2.0 hardware (Infineon, STMicro, Intel fTPM) may omit leading 0x00 bytes.
fn decode_tpm2_be_scalar_32(raw: &[u8], label: &'static str) -> Result<[u8; 32], PresignError> {
    if raw.is_empty() || raw.len() > 32 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2 {label} length {} must be in 1..=32 bytes",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    let offset = 32 - raw.len();
    out[offset..].copy_from_slice(raw);
    Ok(out)
}

/// Bounds-checked zero-panic big-endian reader for TPM 2.0 wire frames.
struct Tpm2Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Tpm2Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], PresignError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            PresignError::AttestationPolicyViolation("TPM2 cursor offset overflow".to_owned())
        })?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| {
            PresignError::AttestationPolicyViolation(format!(
                "truncated TPM2 buffer: needed {len} bytes at offset {}, total {}",
                self.pos,
                self.buf.len()
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], PresignError> {
        let slice = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, PresignError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, PresignError> {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, PresignError> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, PresignError> {
        Ok(u64::from_be_bytes(self.read_fixed::<8>()?))
    }

    fn read_tpm2b(
        &mut self,
        max_len: usize,
        label: &'static str,
    ) -> Result<&'a [u8], PresignError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2B {label} length {len} exceeds maximum {max_len}"
            )));
        }
        self.read_bytes(len)
    }

    fn finish_empty(&self, context: &'static str) -> Result<(), PresignError> {
        if self.pos != self.buf.len() {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "trailing bytes in {context}: {} unread byte(s)",
                self.remaining()
            )));
        }
        Ok(())
    }
}

fn push_tpm2b(
    out: &mut Vec<u8>,
    data: &[u8],
    max_len: usize,
    label: &'static str,
) -> Result<(), PresignError> {
    if data.len() > max_len {
        return Err(PresignError::InvalidField(format!(
            "TPM2B {label} length {} exceeds maximum {max_len}",
            data.len()
        )));
    }
    let len = u16::try_from(data.len())
        .map_err(|_| PresignError::InvalidField(format!("TPM2B {label} length exceeds u16")))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn finalize_tpm2_frame(tag: u16, code: u32, body: &[u8]) -> Result<Vec<u8>, PresignError> {
    let total = TPM2_HEADER_BYTES
        .checked_add(body.len())
        .ok_or_else(|| PresignError::InvalidField("TPM2 frame size overflow".to_owned()))?;
    if total > MAX_TPM2_FRAME_BYTES {
        return Err(PresignError::InvalidField(format!(
            "TPM2 frame size {total} exceeds MAX_TPM2_FRAME_BYTES ({MAX_TPM2_FRAME_BYTES})"
        )));
    }
    let size_u32 = u32::try_from(total)
        .map_err(|_| PresignError::InvalidField("TPM2 frame size exceeds u32".to_owned()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&size_u32.to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm2Header {
    pub tag: u16,
    pub size: u32,
    pub code: u32,
}

impl Tpm2Header {
    pub fn parse_prefix(buf: &[u8]) -> Result<Self, PresignError> {
        let mut cur = Tpm2Cursor::new(buf);
        let tag = cur.read_u16()?;
        if tag != TPM_ST_NO_SESSIONS && tag != TPM_ST_SESSIONS {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "invalid TPM2 header tag: 0x{tag:04x}"
            )));
        }
        let size = cur.read_u32()?;
        let size_usize = usize::try_from(size).map_err(|_| {
            PresignError::AttestationPolicyViolation("TPM2 header size overflow".to_owned())
        })?;
        if !(TPM2_HEADER_BYTES..=MAX_TPM2_FRAME_BYTES).contains(&size_usize) {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "invalid TPM2 frame size {size_usize} (expected {TPM2_HEADER_BYTES}..={MAX_TPM2_FRAME_BYTES})"
            )));
        }
        let code = cur.read_u32()?;
        Ok(Self { tag, size, code })
    }

    pub fn parse_exact_frame(buf: &[u8]) -> Result<Self, PresignError> {
        let hdr = Self::parse_prefix(buf)?;
        if hdr.size as usize != buf.len() {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2 frame length mismatch: header declares {} bytes, actual {}",
                hdr.size,
                buf.len()
            )));
        }
        Ok(hdr)
    }
}

/// 24-PCR SHA-256 bank selection (`TPM_ALG_SHA256 = 0x000B`, 3-byte bitmask for PCR 0..=23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrSelectionSha256 {
    mask: [u8; 3],
}

impl PcrSelectionSha256 {
    pub fn from_mask(mask: [u8; 3]) -> Result<Self, PresignError> {
        if mask == [0, 0, 0] {
            return Err(PresignError::AttestationPolicyViolation(
                "TPM2 SHA-256 PCR selection mask must not be empty".to_owned(),
            ));
        }
        Ok(Self { mask })
    }

    pub fn from_pcr_indices(indices: &[u8]) -> Result<Self, PresignError> {
        if indices.is_empty() {
            return Err(PresignError::InvalidField(
                "PCR index list must not be empty".to_owned(),
            ));
        }
        let mut mask = [0u8; 3];
        for &idx in indices {
            if usize::from(idx) >= TPM2_PCR_COUNT {
                return Err(PresignError::InvalidField(format!(
                    "PCR index {idx} out of range 0..=23"
                )));
            }
            let byte_idx = usize::from(idx / 8);
            let bit_idx = idx % 8;
            mask[byte_idx] |= 1u8 << bit_idx;
        }
        Self::from_mask(mask)
    }

    /// Parse a strict PCR selection specification from either comma-separated indices
    /// (e.g. `"0,7"` or `"0,4,7"`) or a `0x`-prefixed 3-byte lowercase hex bitmask (e.g. `"0x910000"`).
    pub fn parse_spec(spec: &str) -> Result<Self, PresignError> {
        if spec.is_empty() {
            return Err(PresignError::InvalidField(
                "expected PCR selection specification must not be empty".to_owned(),
            ));
        }
        if let Some(hex_mask) = spec.strip_prefix("0x") {
            let mask = decode_hex_fixed::<3>(hex_mask, "expected_pcrs")?;
            return Self::from_mask(mask);
        }
        let mut indices = Vec::new();
        for token in spec.split(',') {
            if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PresignError::InvalidField(format!(
                    "invalid PCR index token '{token}' in '{spec}' (expected comma-separated 0..=23 or 0x<6-hex-mask>)"
                )));
            }
            let idx: u8 = token.parse().map_err(|_| {
                PresignError::InvalidField(format!("PCR index '{token}' out of range 0..=23"))
            })?;
            if usize::from(idx) >= TPM2_PCR_COUNT {
                return Err(PresignError::InvalidField(format!(
                    "PCR index {idx} out of range 0..=23"
                )));
            }
            if indices.contains(&idx) {
                return Err(PresignError::InvalidField(format!(
                    "duplicate PCR index {idx} in '{spec}'"
                )));
            }
            indices.push(idx);
        }
        Self::from_pcr_indices(&indices)
    }

    pub const fn mask(&self) -> [u8; 3] {
        self.mask
    }

    pub fn selected_indices(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for idx in 0..24u8 {
            let byte_idx = usize::from(idx / 8);
            let bit_idx = idx % 8;
            if (self.mask[byte_idx] & (1u8 << bit_idx)) != 0 {
                out.push(idx);
            }
        }
        out
    }

    pub fn count_selected(&self) -> usize {
        (self.mask[0].count_ones() + self.mask[1].count_ones() + self.mask[2].count_ones()) as usize
    }

    fn write_tpml(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        out.push(3u8);
        out.extend_from_slice(&self.mask);
    }

    fn parse_tpml(cur: &mut Tpm2Cursor<'_>) -> Result<Self, PresignError> {
        let count = cur.read_u32()?;
        if count != 1 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPML_PCR_SELECTION count must be 1 (SHA-256 bank), got {count}"
            )));
        }
        let hash_alg = cur.read_u16()?;
        if hash_alg != TPM_ALG_SHA256 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "unsupported PCR bank algorithm 0x{hash_alg:04x}; only TPM_ALG_SHA256 (0x000b) is permitted"
            )));
        }
        let sizeof_select = cur.read_u8()?;
        if sizeof_select != 3 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "invalid sizeofSelect {sizeof_select} in TPMS_PCR_SELECTION (expected 3)"
            )));
        }
        let mask = cur.read_fixed::<3>()?;
        Self::from_mask(mask)
    }
}

/// Compute the TCG TPM 2.0 SHA-256 composite PCR digest over selected PCRs in ascending order.
pub fn compute_pcr_composite_sha256(
    pcrs: &[[u8; 32]; TPM2_PCR_COUNT],
    selection: &PcrSelectionSha256,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for idx in selection.selected_indices() {
        hasher.update(pcrs[usize::from(idx)]);
    }
    hasher.finalize().into()
}

// ============================================================================
// Command Builders & Response Parsers (TCG TPM 2.0 Part 3)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmTaggedProperty {
    pub property: u32,
    pub value: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tpm2CapabilityData {
    Handles(Vec<u32>),
    TpmProperties(Vec<TpmTaggedProperty>),
    Pcrs(Vec<(u16, Vec<u8>)>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2CapabilityResponse {
    pub more_data: bool,
    pub capability: u32,
    pub data: Tpm2CapabilityData,
}

pub fn build_tpm2_get_capability_command(
    capability: u32,
    property: u32,
    property_count: u32,
) -> Result<Vec<u8>, PresignError> {
    if capability != TPM_CAP_HANDLES
        && capability != TPM_CAP_TPM_PROPERTIES
        && capability != TPM_CAP_PCRS
    {
        return Err(PresignError::InvalidField(format!(
            "unsupported TPM2 capability 0x{capability:08x}"
        )));
    }
    if property_count == 0 || property_count > MAX_CAPABILITY_PROPERTIES {
        return Err(PresignError::InvalidField(format!(
            "TPM2 GetCapability property_count must be 1..={MAX_CAPABILITY_PROPERTIES}, got {property_count}"
        )));
    }
    let mut body = Vec::with_capacity(12);
    body.extend_from_slice(&capability.to_be_bytes());
    body.extend_from_slice(&property.to_be_bytes());
    body.extend_from_slice(&property_count.to_be_bytes());
    finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM2_CC_GET_CAPABILITY, &body)
}

pub fn parse_tpm2_get_capability_response(
    frame: &[u8],
) -> Result<Tpm2CapabilityResponse, PresignError> {
    let hdr = Tpm2Header::parse_exact_frame(frame)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_GetCapability failed with response code 0x{:08x}",
            hdr.code
        )));
    }
    if hdr.tag != TPM_ST_NO_SESSIONS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_GetCapability unexpected response tag 0x{:04x}",
            hdr.tag
        )));
    }
    let mut cur = Tpm2Cursor::new(&frame[TPM2_HEADER_BYTES..]);
    let more_raw = cur.read_u8()?;
    let more_data = match more_raw {
        0 => false,
        1 => true,
        other => {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "invalid TPMI_YES_NO byte {other} in GetCapability response"
            )))
        }
    };
    let capability = cur.read_u32()?;
    let data = match capability {
        TPM_CAP_HANDLES => {
            let count = cur.read_u32()?;
            if count > MAX_CAPABILITY_PROPERTIES {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "TPM_CAP_HANDLES count {count} exceeds {MAX_CAPABILITY_PROPERTIES}"
                )));
            }
            let mut handles = Vec::with_capacity(count as usize);
            for _ in 0..count {
                handles.push(cur.read_u32()?);
            }
            Tpm2CapabilityData::Handles(handles)
        }
        TPM_CAP_TPM_PROPERTIES => {
            let count = cur.read_u32()?;
            if count > MAX_CAPABILITY_PROPERTIES {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "TPM_CAP_TPM_PROPERTIES count {count} exceeds {MAX_CAPABILITY_PROPERTIES}"
                )));
            }
            let mut props = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let property = cur.read_u32()?;
                let value = cur.read_u32()?;
                props.push(TpmTaggedProperty { property, value });
            }
            Tpm2CapabilityData::TpmProperties(props)
        }
        TPM_CAP_PCRS => {
            let count = cur.read_u32()?;
            if count > 8 {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "TPM_CAP_PCRS bank count {count} exceeds 8"
                )));
            }
            let mut banks = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let hash_alg = cur.read_u16()?;
                let sz = usize::from(cur.read_u8()?);
                if sz == 0 || sz > 4 {
                    return Err(PresignError::AttestationPolicyViolation(format!(
                        "invalid PCR sizeofSelect {sz} in TPM_CAP_PCRS"
                    )));
                }
                let select = cur.read_bytes(sz)?.to_vec();
                banks.push((hash_alg, select));
            }
            Tpm2CapabilityData::Pcrs(banks)
        }
        other => {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "unexpected capability 0x{other:08x} in GetCapability response"
            )))
        }
    };
    cur.finish_empty("TPM2_GetCapability response")?;
    Ok(Tpm2CapabilityResponse {
        more_data,
        capability,
        data,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2PcrReadResponse {
    pub pcr_update_counter: u32,
    pub selection: PcrSelectionSha256,
    pub digests: Vec<[u8; 32]>,
}

pub fn build_tpm2_pcr_read_command(selection: PcrSelectionSha256) -> Result<Vec<u8>, PresignError> {
    let mut body = Vec::with_capacity(10);
    selection.write_tpml(&mut body);
    finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM2_CC_PCR_READ, &body)
}

pub fn parse_tpm2_pcr_read_response(frame: &[u8]) -> Result<Tpm2PcrReadResponse, PresignError> {
    let hdr = Tpm2Header::parse_exact_frame(frame)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_PCR_Read failed with response code 0x{:08x}",
            hdr.code
        )));
    }
    if hdr.tag != TPM_ST_NO_SESSIONS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_PCR_Read unexpected response tag 0x{:04x}",
            hdr.tag
        )));
    }
    let mut cur = Tpm2Cursor::new(&frame[TPM2_HEADER_BYTES..]);
    let pcr_update_counter = cur.read_u32()?;
    let selection = PcrSelectionSha256::parse_tpml(&mut cur)?;
    let digest_count = cur.read_u32()?;
    let expected_count = selection.count_selected();
    if digest_count as usize != expected_count {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_PCR_Read digest count {digest_count} does not match selected PCR bit count {expected_count}"
        )));
    }
    let mut digests = Vec::with_capacity(expected_count);
    for _ in 0..expected_count {
        let raw = cur.read_tpm2b(TPM2_SHA256_DIGEST_BYTES, "PCR digest")?;
        if raw.len() != TPM2_SHA256_DIGEST_BYTES {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2_PCR_Read digest length {} != 32",
                raw.len()
            )));
        }
        let mut d = [0u8; 32];
        d.copy_from_slice(raw);
        digests.push(d);
    }
    cur.finish_empty("TPM2_PCR_Read response")?;
    Ok(Tpm2PcrReadResponse {
        pcr_update_counter,
        selection,
        digests,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2ReadPublicResponse {
    pub object_attributes: u32,
    pub public_key_sec1: [u8; 65],
    pub name: Vec<u8>,
    pub qualified_name: Vec<u8>,
}

pub fn build_tpm2_read_public_command(persistent_handle: u32) -> Result<Vec<u8>, PresignError> {
    validate_persistent_handle(persistent_handle)?;
    let body = persistent_handle.to_be_bytes();
    finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM2_CC_READ_PUBLIC, &body)
}

fn serialize_p256_tpmt_public(sec1: &[u8; 65], object_attributes: u32) -> Vec<u8> {
    let mut pub_area = Vec::with_capacity(90);
    pub_area.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    pub_area.extend_from_slice(&object_attributes.to_be_bytes());
    // authPolicy: empty TPM2B_DIGEST
    pub_area.extend_from_slice(&0u16.to_be_bytes());
    // TPMS_ECC_PARMS: symmetric=NULL, scheme=ECDSA(SHA256), curveID=NIST_P256, kdf=NULL
    pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // TPMS_ECC_POINT: x (32 B), y (32 B)
    pub_area.extend_from_slice(&32u16.to_be_bytes());
    pub_area.extend_from_slice(&sec1[1..33]);
    pub_area.extend_from_slice(&32u16.to_be_bytes());
    pub_area.extend_from_slice(&sec1[33..65]);
    pub_area
}

fn compute_tpm2_object_name(tpmt_public_bytes: &[u8]) -> Vec<u8> {
    let digest = sha256_bytes(tpmt_public_bytes);
    let mut name = Vec::with_capacity(34);
    name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    name.extend_from_slice(&digest);
    name
}

fn parse_p256_restricted_ak_tpmt_public(
    tpmt_public_bytes: &[u8],
    context: &'static str,
) -> Result<(u32, [u8; 65]), PresignError> {
    if tpmt_public_bytes.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "{context} returned empty TPM2B_PUBLIC"
        )));
    }
    let mut pcur = Tpm2Cursor::new(tpmt_public_bytes);
    let alg_type = pcur.read_u16()?;
    if alg_type != TPM_ALG_ECC {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 public key algorithm 0x{alg_type:04x} (expected TPM_ALG_ECC)"
        )));
    }
    let name_alg = pcur.read_u16()?;
    if name_alg != TPM_ALG_SHA256 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 nameAlg 0x{name_alg:04x} (expected TPM_ALG_SHA256)"
        )));
    }
    let object_attributes = pcur.read_u32()?;
    if (object_attributes & MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES)
        != MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES
    {
        let missing = MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES & !object_attributes;
        return Err(PresignError::AttestationPolicyViolation(format!(
            "{context} AK object_attributes 0x{object_attributes:08x} missing mandatory restricted AK flags 0x{missing:08x} (required: fixedTPM|fixedParent|sensitiveDataOrigin|restricted|sign_encrypt)"
        )));
    }
    if (object_attributes & TPMA_OBJECT_DECRYPT) != 0 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "{context} AK object_attributes 0x{object_attributes:08x} sets forbidden TPMA_OBJECT_DECRYPT (0x{TPMA_OBJECT_DECRYPT:08x}) on restricted signing AK"
        )));
    }
    let _auth_policy = pcur.read_tpm2b(64, "authPolicy")?;
    let symmetric = pcur.read_u16()?;
    if symmetric != TPM_ALG_NULL {
        return Err(PresignError::AttestationPolicyViolation(
            "restricted TPM2 signing key must have symmetric == TPM_ALG_NULL".to_owned(),
        ));
    }
    let scheme = pcur.read_u16()?;
    if scheme != TPM_ALG_ECDSA {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 ECC signing scheme 0x{scheme:04x} (expected TPM_ALG_ECDSA)"
        )));
    }
    let scheme_hash = pcur.read_u16()?;
    if scheme_hash != TPM_ALG_SHA256 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 ECDSA hash 0x{scheme_hash:04x} (expected TPM_ALG_SHA256)"
        )));
    }
    let curve_id = pcur.read_u16()?;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 ECC curve 0x{curve_id:04x} (expected TPM_ECC_NIST_P256)"
        )));
    }
    let kdf = pcur.read_u16()?;
    if kdf != TPM_ALG_NULL {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 ECC KDF 0x{kdf:04x} (expected TPM_ALG_NULL)"
        )));
    }
    let x = decode_tpm2_be_scalar_32(pcur.read_tpm2b(32, "ecc_x")?, "ecc_x")?;
    let y = decode_tpm2_be_scalar_32(pcur.read_tpm2b(32, "ecc_y")?, "ecc_y")?;
    pcur.finish_empty("TPMT_PUBLIC")?;

    let mut public_key_sec1 = [0u8; 65];
    public_key_sec1[0] = 0x04;
    public_key_sec1[1..33].copy_from_slice(&x);
    public_key_sec1[33..65].copy_from_slice(&y);
    validate_uncompressed_p256_sec1(&public_key_sec1)?;

    Ok((object_attributes, public_key_sec1))
}

pub fn parse_tpm2_read_public_response(
    frame: &[u8],
) -> Result<Tpm2ReadPublicResponse, PresignError> {
    let hdr = Tpm2Header::parse_exact_frame(frame)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_ReadPublic failed with response code 0x{:08x}",
            hdr.code
        )));
    }
    if hdr.tag != TPM_ST_NO_SESSIONS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_ReadPublic unexpected response tag 0x{:04x}",
            hdr.tag
        )));
    }
    let mut cur = Tpm2Cursor::new(&frame[TPM2_HEADER_BYTES..]);
    let tpmt_public_bytes = cur.read_tpm2b(512, "outPublic")?;
    let (object_attributes, public_key_sec1) =
        parse_p256_restricted_ak_tpmt_public(tpmt_public_bytes, "TPM2_ReadPublic")?;

    let name = cur.read_tpm2b(MAX_TPM2B_NAME_BYTES, "name")?.to_vec();
    let expected_name = compute_tpm2_object_name(tpmt_public_bytes);
    if !ct_eq_slice(&name, &expected_name) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_ReadPublic object name does not match SHA-256(TPMT_PUBLIC)".to_owned(),
        ));
    }
    let qualified_name = cur
        .read_tpm2b(MAX_TPM2B_NAME_BYTES, "qualifiedName")?
        .to_vec();
    if qualified_name.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_ReadPublic returned empty qualifiedName".to_owned(),
        ));
    }
    cur.finish_empty("TPM2_ReadPublic response")?;

    Ok(Tpm2ReadPublicResponse {
        object_attributes,
        public_key_sec1,
        name,
        qualified_name,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2CreatePrimaryResponse {
    pub transient_handle: u32,
    pub object_attributes: u32,
    pub public_key_sec1: [u8; 65],
    pub name: Vec<u8>,
    pub creation_hash: Vec<u8>,
    pub creation_ticket_hierarchy: u32,
}

/// Build a TCG TPM 2.0 Part 3 `TPM2_CreatePrimary` command (`0x0000_0131`) creating a
/// transient restricted NIST P-256 ECDSA(SHA-256) signing primary key under `TPM_RH_NULL`
/// or `TPM_RH_OWNER` using an empty-password `TPM_RS_PW` authorization session.
pub fn build_tpm2_create_primary_p256_ak_command(hierarchy: u32) -> Result<Vec<u8>, PresignError> {
    validate_transient_primary_hierarchy(hierarchy)?;

    // TPMT_PUBLIC template for restricted P-256 ECDSA(SHA-256) signing primary key.
    let mut in_public = Vec::with_capacity(24);
    in_public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    in_public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    in_public.extend_from_slice(&DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES.to_be_bytes());
    in_public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy (empty TPM2B_DIGEST)
    in_public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric = TPM_ALG_NULL
    in_public.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes()); // scheme = TPM_ALG_ECDSA
    in_public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // scheme.details.hashAlg = SHA256
    in_public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes()); // curveID = NIST_P256
    in_public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf = TPM_ALG_NULL
    in_public.extend_from_slice(&0u16.to_be_bytes()); // unique.ecc.x (empty)
    in_public.extend_from_slice(&0u16.to_be_bytes()); // unique.ecc.y (empty)

    let mut body = Vec::with_capacity(64);
    // Handle area: primaryHandle
    body.extend_from_slice(&hierarchy.to_be_bytes());
    // Authorization area: single empty-password TPM_RS_PW session (9 bytes)
    body.extend_from_slice(&9u32.to_be_bytes());
    body.extend_from_slice(&TPM_RS_PW.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // nonceCaller (empty)
    body.push(0x00); // sessionAttributes (PW session)
    body.extend_from_slice(&0u16.to_be_bytes()); // hmac / auth (empty)
                                                 // Parameters area:
                                                 // 1. inSensitive (TPM2B_SENSITIVE_CREATE: size=4, userAuth=0x0000, data=0x0000)
    push_tpm2b(&mut body, &[0u8; 4], 128, "inSensitive")?;
    // 2. inPublic (TPM2B_PUBLIC)
    push_tpm2b(&mut body, &in_public, 512, "inPublic")?;
    // 3. outsideInfo (empty TPM2B_DATA)
    body.extend_from_slice(&0u16.to_be_bytes());
    // 4. creationPCR (empty TPML_PCR_SELECTION: count = 0)
    body.extend_from_slice(&0u32.to_be_bytes());

    finalize_tpm2_frame(TPM_ST_SESSIONS, TPM2_CC_CREATE_PRIMARY, &body)
}

pub fn parse_tpm2_create_primary_response(
    frame: &[u8],
) -> Result<Tpm2CreatePrimaryResponse, PresignError> {
    let hdr = Tpm2Header::parse_exact_frame(frame)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_CreatePrimary failed with response code 0x{:08x}",
            hdr.code
        )));
    }
    if hdr.tag != TPM_ST_SESSIONS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_CreatePrimary unexpected response tag 0x{:04x} (expected TPM_ST_SESSIONS)",
            hdr.tag
        )));
    }
    let mut cur = Tpm2Cursor::new(&frame[TPM2_HEADER_BYTES..]);
    let transient_handle = validate_transient_handle(cur.read_u32()?)?;
    let param_size = usize::try_from(cur.read_u32()?).map_err(|_| {
        PresignError::AttestationPolicyViolation(
            "TPM2_CreatePrimary parameterSize overflow".to_owned(),
        )
    })?;
    let param_bytes = cur.read_bytes(param_size)?;

    // Auth session response trailer (nonceTPM, sessionAttributes, hmac)
    let _nonce_tpm = cur.read_tpm2b(64, "nonceTPM")?;
    let _session_attrs = cur.read_u8()?;
    let _hmac = cur.read_tpm2b(64, "hmac")?;
    cur.finish_empty("TPM2_CreatePrimary response session trailer")?;

    let mut pcur = Tpm2Cursor::new(param_bytes);
    // 1. outPublic (TPM2B_PUBLIC)
    let tpmt_public_bytes = pcur.read_tpm2b(512, "outPublic")?;
    let (object_attributes, public_key_sec1) =
        parse_p256_restricted_ak_tpmt_public(tpmt_public_bytes, "TPM2_CreatePrimary")?;
    // 2. creationData (TPM2B_CREATION_DATA)
    let creation_data = pcur.read_tpm2b(2048, "creationData")?;
    // 3. creationHash (TPM2B_DIGEST)
    let creation_hash = pcur.read_tpm2b(64, "creationHash")?.to_vec();
    let creation_hash_arr: [u8; TPM2_SHA256_DIGEST_BYTES] =
        creation_hash.as_slice().try_into().map_err(|_| {
            PresignError::AttestationPolicyViolation(format!(
                "TPM2_CreatePrimary creationHash length {} != 32",
                creation_hash.len()
            ))
        })?;
    let expected_creation_hash = sha256_bytes(creation_data);
    if !ct_eq_32(&expected_creation_hash, &creation_hash_arr) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_CreatePrimary creationHash does not match SHA-256(creationData)".to_owned(),
        ));
    }
    // 4. creationTicket (TPMT_TK_CREATION: tag=0x8021, hierarchy, digest)
    let ticket_tag = pcur.read_u16()?;
    if ticket_tag != TPM_ST_CREATION {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_CreatePrimary creationTicket tag 0x{ticket_tag:04x} != TPM_ST_CREATION (0x{TPM_ST_CREATION:04x})"
        )));
    }
    let creation_ticket_hierarchy = pcur.read_u32()?;
    validate_transient_primary_hierarchy(creation_ticket_hierarchy)?;
    let _ticket_digest = pcur.read_tpm2b(64, "creationTicket.digest")?;
    // 5. name (TPM2B_NAME)
    let name = pcur.read_tpm2b(MAX_TPM2B_NAME_BYTES, "name")?.to_vec();
    let expected_name = compute_tpm2_object_name(tpmt_public_bytes);
    if !ct_eq_slice(&name, &expected_name) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_CreatePrimary object name does not match SHA-256(TPMT_PUBLIC)".to_owned(),
        ));
    }
    pcur.finish_empty("TPM2_CreatePrimary parameters")?;

    Ok(Tpm2CreatePrimaryResponse {
        transient_handle,
        object_attributes,
        public_key_sec1,
        name,
        creation_hash,
        creation_ticket_hierarchy,
    })
}

/// Build a TCG TPM 2.0 Part 3 §28.4 `TPM2_FlushContext` command (`0x0000_0165`, 14 bytes).
/// Per Table 159, `flushHandle` is placed in the parameters area with `TPM_ST_NO_SESSIONS`.
pub fn build_tpm2_flush_context_command(handle: u32) -> Result<Vec<u8>, PresignError> {
    validate_transient_handle(handle)?;
    let body = handle.to_be_bytes();
    finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM2_CC_FLUSH_CONTEXT, &body)
}

pub fn parse_tpm2_flush_context_response(frame: &[u8]) -> Result<(), PresignError> {
    let hdr = Tpm2Header::parse_exact_frame(frame)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_FlushContext failed with response code 0x{:08x}",
            hdr.code
        )));
    }
    if hdr.tag != TPM_ST_NO_SESSIONS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_FlushContext unexpected response tag 0x{:04x} (expected TPM_ST_NO_SESSIONS)",
            hdr.tag
        )));
    }
    if hdr.size as usize != TPM2_HEADER_BYTES {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_FlushContext unexpected response size {} (expected {TPM2_HEADER_BYTES})",
            hdr.size
        )));
    }
    Ok(())
}

/// TCG Part 2 §10.11.1 `TPMS_CLOCK_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmsClockInfo {
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
}

/// TCG Part 2 §10.12.4 `TPMS_QUOTE_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmsQuoteInfo {
    pub pcr_select: PcrSelectionSha256,
    pub pcr_digest: [u8; 32],
}

/// TCG Part 2 §10.12.8 `TPMS_ATTEST` specialized for `TPM_ST_ATTEST_QUOTE` (`0x8018`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmsAttestQuote {
    pub qualified_signer: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub clock_info: TpmsClockInfo,
    pub firmware_version: u64,
    pub quote_info: TpmsQuoteInfo,
}

impl TpmsAttestQuote {
    pub fn to_bytes(&self) -> Result<Vec<u8>, PresignError> {
        if self.qualified_signer.is_empty() || self.qualified_signer.len() > MAX_TPM2B_NAME_BYTES {
            return Err(PresignError::InvalidField(
                "TPMS_ATTEST qualifiedSigner must be 1..=68 bytes".to_owned(),
            ));
        }
        if self.extra_data.len() > MAX_TPM2B_EXTRA_DATA_BYTES {
            return Err(PresignError::InvalidField(
                "TPMS_ATTEST extraData exceeds 64 bytes".to_owned(),
            ));
        }
        let _ = PcrSelectionSha256::from_mask(self.quote_info.pcr_select.mask())?;

        let mut out = Vec::with_capacity(144);
        out.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        out.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
        push_tpm2b(
            &mut out,
            &self.qualified_signer,
            MAX_TPM2B_NAME_BYTES,
            "qualifiedSigner",
        )?;
        push_tpm2b(
            &mut out,
            &self.extra_data,
            MAX_TPM2B_EXTRA_DATA_BYTES,
            "extraData",
        )?;
        out.extend_from_slice(&self.clock_info.clock.to_be_bytes());
        out.extend_from_slice(&self.clock_info.reset_count.to_be_bytes());
        out.extend_from_slice(&self.clock_info.restart_count.to_be_bytes());
        out.push(u8::from(self.clock_info.safe));
        out.extend_from_slice(&self.firmware_version.to_be_bytes());
        self.quote_info.pcr_select.write_tpml(&mut out);
        push_tpm2b(
            &mut out,
            &self.quote_info.pcr_digest,
            TPM2_SHA256_DIGEST_BYTES,
            "pcrDigest",
        )?;
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PresignError> {
        let mut cur = Tpm2Cursor::new(bytes);
        let magic = cur.read_u32()?;
        if magic != TPM_GENERATED_VALUE {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "invalid TPMS_ATTEST magic 0x{magic:08x} (expected 0x{TPM_GENERATED_VALUE:08x})"
            )));
        }
        let attest_type = cur.read_u16()?;
        if attest_type != TPM_ST_ATTEST_QUOTE {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "unexpected TPMS_ATTEST type 0x{attest_type:04x} (expected TPM_ST_ATTEST_QUOTE 0x{TPM_ST_ATTEST_QUOTE:04x})"
            )));
        }
        let qualified_signer = cur
            .read_tpm2b(MAX_TPM2B_NAME_BYTES, "qualifiedSigner")?
            .to_vec();
        if qualified_signer.is_empty() {
            return Err(PresignError::AttestationPolicyViolation(
                "TPMS_ATTEST qualifiedSigner must not be empty".to_owned(),
            ));
        }
        let extra_data = cur
            .read_tpm2b(MAX_TPM2B_EXTRA_DATA_BYTES, "extraData")?
            .to_vec();
        let clock = cur.read_u64()?;
        let reset_count = cur.read_u32()?;
        let restart_count = cur.read_u32()?;
        let safe_raw = cur.read_u8()?;
        let safe = match safe_raw {
            0 => false,
            1 => true,
            other => {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "invalid TPMI_YES_NO safe flag {other} in TPMS_CLOCK_INFO"
                )))
            }
        };
        let firmware_version = cur.read_u64()?;
        let pcr_select = PcrSelectionSha256::parse_tpml(&mut cur)?;
        let pcr_digest_raw = cur.read_tpm2b(TPM2_SHA256_DIGEST_BYTES, "pcrDigest")?;
        if pcr_digest_raw.len() != TPM2_SHA256_DIGEST_BYTES {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPMS_QUOTE_INFO pcrDigest must be 32 bytes, got {}",
                pcr_digest_raw.len()
            )));
        }
        let mut pcr_digest = [0u8; 32];
        pcr_digest.copy_from_slice(pcr_digest_raw);
        cur.finish_empty("TPMS_ATTEST")?;

        Ok(Self {
            qualified_signer,
            extra_data,
            clock_info: TpmsClockInfo {
                clock,
                reset_count,
                restart_count,
                safe,
            },
            firmware_version,
            quote_info: TpmsQuoteInfo {
                pcr_select,
                pcr_digest,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2QuoteResponse {
    pub tpms_attest_bytes: Vec<u8>,
    pub attest: TpmsAttestQuote,
    pub signature_r: [u8; 32],
    pub signature_s: [u8; 32],
}

pub fn build_tpm2_quote_command_for_handle(
    sign_handle: u32,
    extra_data: &[u8],
    selection: PcrSelectionSha256,
) -> Result<Vec<u8>, PresignError> {
    validate_sign_handle(sign_handle)?;
    if extra_data.is_empty() || extra_data.len() > MAX_TPM2B_EXTRA_DATA_BYTES {
        return Err(PresignError::InvalidField(format!(
            "TPM2_Quote extraData must be 1..={MAX_TPM2B_EXTRA_DATA_BYTES} bytes"
        )));
    }
    let mut body = Vec::with_capacity(80);
    // Handle area: signHandle
    body.extend_from_slice(&sign_handle.to_be_bytes());
    // Authorization area: single empty-password TPM_RS_PW session (9 bytes)
    body.extend_from_slice(&9u32.to_be_bytes());
    body.extend_from_slice(&TPM_RS_PW.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // nonceCaller
    body.push(0x00); // sessionAttributes (PW session)
    body.extend_from_slice(&0u16.to_be_bytes()); // hmac
                                                 // Parameters area: qualifyingData, inScheme=ECDSA(SHA256), PCRselect
    push_tpm2b(
        &mut body,
        extra_data,
        MAX_TPM2B_EXTRA_DATA_BYTES,
        "qualifyingData",
    )?;
    body.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    body.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    selection.write_tpml(&mut body);
    finalize_tpm2_frame(TPM_ST_SESSIONS, TPM2_CC_QUOTE, &body)
}

pub fn build_tpm2_quote_command(
    sign_handle: u32,
    extra_data: &[u8],
    selection: PcrSelectionSha256,
) -> Result<Vec<u8>, PresignError> {
    validate_persistent_handle(sign_handle)?;
    build_tpm2_quote_command_for_handle(sign_handle, extra_data, selection)
}

pub fn parse_tpm2_quote_response(frame: &[u8]) -> Result<Tpm2QuoteResponse, PresignError> {
    let hdr = Tpm2Header::parse_exact_frame(frame)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_Quote failed with response code 0x{:08x}",
            hdr.code
        )));
    }
    if hdr.tag != TPM_ST_SESSIONS {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_Quote unexpected response tag 0x{:04x} (expected TPM_ST_SESSIONS)",
            hdr.tag
        )));
    }
    let mut cur = Tpm2Cursor::new(&frame[TPM2_HEADER_BYTES..]);
    let param_size = usize::try_from(cur.read_u32()?).map_err(|_| {
        PresignError::AttestationPolicyViolation("TPM2_Quote parameterSize overflow".to_owned())
    })?;
    let param_bytes = cur.read_bytes(param_size)?;

    // Parse acknowledgement auth session area (nonceTPM, sessionAttributes, hmac)
    let _nonce_tpm = cur.read_tpm2b(64, "nonceTPM")?;
    let _session_attrs = cur.read_u8()?;
    let _hmac = cur.read_tpm2b(64, "hmac")?;
    cur.finish_empty("TPM2_Quote response session trailer")?;

    let mut pcur = Tpm2Cursor::new(param_bytes);
    let tpms_attest_bytes = pcur.read_tpm2b(1024, "quoted")?.to_vec();
    let attest = TpmsAttestQuote::from_bytes(&tpms_attest_bytes)?;

    let sig_alg = pcur.read_u16()?;
    if sig_alg != TPM_ALG_ECDSA {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2_Quote signature algorithm 0x{sig_alg:04x} (expected TPM_ALG_ECDSA)"
        )));
    }
    let sig_hash = pcur.read_u16()?;
    if sig_hash != TPM_ALG_SHA256 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2_Quote signature hash 0x{sig_hash:04x} (expected TPM_ALG_SHA256)"
        )));
    }
    let signature_r = decode_tpm2_be_scalar_32(pcur.read_tpm2b(32, "signatureR")?, "signatureR")?;
    let signature_s = decode_tpm2_be_scalar_32(pcur.read_tpm2b(32, "signatureS")?, "signatureS")?;
    pcur.finish_empty("TPM2_Quote parameters")?;

    Ok(Tpm2QuoteResponse {
        tpms_attest_bytes,
        attest,
        signature_r,
        signature_s,
    })
}

// ============================================================================
// TPMS_ATTEST Quote Verification & Serialization Schemas
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tpm2QuoteAttestationFileV1 {
    pub schema: String,
    pub evidence_tier: EvidenceTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub tpms_attest_hex: String,
    pub signature_r_hex: String,
    pub signature_s_hex: String,
}

impl Tpm2QuoteAttestationFileV1 {
    pub fn parse_tpms_attest(&self) -> Result<TpmsAttestQuote, PresignError> {
        let raw_attest = decode_hex_bounded_lower(&self.tpms_attest_hex, "tpms_attest_hex", 1024)?;
        TpmsAttestQuote::from_bytes(&raw_attest)
    }
}

impl Tpm2QuoteResponse {
    pub fn to_attestation_file(
        &self,
        evidence_tier: EvidenceTier,
        key_id: Option<String>,
        device_id: Option<String>,
    ) -> Tpm2QuoteAttestationFileV1 {
        Tpm2QuoteAttestationFileV1 {
            schema: TPM2_QUOTE_ATTESTATION_SCHEMA_V1.to_owned(),
            evidence_tier,
            key_id,
            device_id,
            tpms_attest_hex: encode_hex(&self.tpms_attest_bytes),
            signature_r_hex: encode_hex(&self.signature_r),
            signature_s_hex: encode_hex(&self.signature_s),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tpm2PublicKeyFileV1 {
    pub schema: String,
    pub key_id: String,
    pub device_id: String,
    pub provisioned_evidence_tier: EvidenceTier,
    pub ak_public_key_sec1_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_handle: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pcr_digest_sha256: Option<String>,
}

impl Tpm2PublicKeyFileV1 {
    pub fn to_pinned_ak_key(&self) -> Result<PinnedTpm2AkKey, PresignError> {
        if self.schema != TPM2_PUBLIC_KEY_SCHEMA_V1 {
            return Err(PresignError::InvalidField(format!(
                "unsupported TPM2 public key schema: expected {TPM2_PUBLIC_KEY_SCHEMA_V1}, got {}",
                self.schema
            )));
        }
        validate_key_id(&self.key_id)?;
        validate_key_id(&self.device_id)?;
        if let Some(handle) = self.persistent_handle {
            validate_persistent_handle(handle)?;
        }
        let sec1 = decode_hex_fixed::<65>(&self.ak_public_key_sec1_hex, "ak_public_key_sec1_hex")?;
        validate_uncompressed_p256_sec1(&sec1)?;
        let expected_pcr = match self.expected_pcr_digest_sha256.as_deref() {
            Some(h) => Some(decode_hex_fixed::<32>(h, "expected_pcr_digest_sha256")?),
            None => None,
        };
        Ok(PinnedTpm2AkKey {
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            ak_public_key_sec1: sec1,
            expected_pcr_digest_sha256: expected_pcr,
            provisioned_evidence_tier: self.provisioned_evidence_tier,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTpm2AkKey {
    pub key_id: String,
    pub device_id: String,
    pub ak_public_key_sec1: [u8; 65],
    pub expected_pcr_digest_sha256: Option<[u8; 32]>,
    pub provisioned_evidence_tier: EvidenceTier,
}

pub type PinnedTpm2Ak = PinnedTpm2AkKey;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2QuoteVerificationReport {
    pub verified: bool,
    pub evidence_tier: EvidenceTier,
    pub pcr_indices: Vec<u8>,
    pub pcr_digest_sha256: String,
    pub extra_data_hex: String,
    pub qualified_signer_hex: String,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
    pub firmware_version: u64,
}

fn decode_hex_bounded_lower(
    input: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<Vec<u8>, PresignError> {
    let raw = input.as_bytes();
    if raw.is_empty() || raw.len() % 2 != 0 || raw.len() / 2 > max_bytes {
        return Err(PresignError::InvalidHex {
            field,
            reason: "unexpected hex length",
        });
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => {
                return Err(PresignError::InvalidHex {
                    field,
                    reason: "non-lowercase-hex character",
                })
            }
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => {
                return Err(PresignError::InvalidHex {
                    field,
                    reason: "non-lowercase-hex character",
                })
            }
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Fail-closed verification of a raw `TPMS_ATTEST` Quote byte buffer and P-256 `(r, s)` ECDSA
/// signature against a pinned uncompressed SEC1 P-256 public key, expected 32-byte `extraData`,
/// expected non-empty SHA-256 `PcrSelectionSha256`, and expected 32-byte SHA-256 `pcrDigest`.
#[allow(clippy::too_many_arguments)]
pub fn verify_tpm2_quote_attestation(
    tpms_attest_bytes: &[u8],
    signature_r: &[u8; 32],
    signature_s: &[u8; 32],
    ak_public_key_sec1: &[u8; 65],
    expected_extra_data: &[u8; 32],
    expected_pcr_digest: &[u8; 32],
    expected_pcr_selection: PcrSelectionSha256,
    evidence_tier: EvidenceTier,
) -> Result<Tpm2QuoteVerificationReport, PresignError> {
    let _ = PcrSelectionSha256::from_mask(expected_pcr_selection.mask())?;
    let verifying_key = validate_uncompressed_p256_sec1(ak_public_key_sec1).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid TPM2 AK P-256 public key: {e}"))
    })?;

    let attest = TpmsAttestQuote::from_bytes(tpms_attest_bytes)?;
    if attest.quote_info.pcr_select != expected_pcr_selection {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPMS_ATTEST PCR selection {:?} does not match expected PCR selection {:?}",
            attest.quote_info.pcr_select.selected_indices(),
            expected_pcr_selection.selected_indices()
        )));
    }
    if attest.extra_data.len() != 32 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPMS_ATTEST extraData length must be 32 bytes, got {}",
            attest.extra_data.len()
        )));
    }
    let mut actual_extra = [0u8; 32];
    actual_extra.copy_from_slice(&attest.extra_data);
    if !ct_eq_32(&actual_extra, expected_extra_data) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPMS_ATTEST extraData binding digest mismatch".to_owned(),
        ));
    }
    if !ct_eq_32(&attest.quote_info.pcr_digest, expected_pcr_digest) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPMS_ATTEST SHA-256 pcrDigest mismatch (PCR state tampered)".to_owned(),
        ));
    }

    let sig = P256Signature::from_scalars(*signature_r, *signature_s).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid P-256 ECDSA (r, s) scalars in TPM2 Quote: {e}"
        ))
    })?;
    let normalized = sig.normalize_s();
    if !ct_eq_slice(sig.to_bytes().as_slice(), normalized.to_bytes().as_slice()) {
        return Err(PresignError::AttestationPolicyViolation(
            "non-canonical high-S P-256 ECDSA signature rejected in TPM2 Quote".to_owned(),
        ));
    }

    verifying_key.verify(tpms_attest_bytes, &sig).map_err(|_| {
        PresignError::AttestationPolicyViolation(
            "TPM2 Quote P-256 ECDSA signature verification failed".to_owned(),
        )
    })?;

    Ok(Tpm2QuoteVerificationReport {
        verified: true,
        evidence_tier,
        pcr_indices: attest.quote_info.pcr_select.selected_indices(),
        pcr_digest_sha256: encode_hex(&attest.quote_info.pcr_digest),
        extra_data_hex: encode_hex(&actual_extra),
        qualified_signer_hex: encode_hex(&attest.qualified_signer),
        clock: attest.clock_info.clock,
        reset_count: attest.clock_info.reset_count,
        restart_count: attest.clock_info.restart_count,
        safe: attest.clock_info.safe,
        firmware_version: attest.firmware_version,
    })
}

pub fn save_tpm2_quote_attestation_file(
    path: &Path,
    file: &Tpm2QuoteAttestationFileV1,
) -> Result<(), PresignError> {
    if file.schema != TPM2_QUOTE_ATTESTATION_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported TPM2 quote attestation schema: {}",
            file.schema
        )));
    }
    if let Some(ref kid) = file.key_id {
        validate_key_id(kid)?;
    }
    if let Some(ref did) = file.device_id {
        validate_key_id(did)?;
    }
    let raw_attest = decode_hex_bounded_lower(&file.tpms_attest_hex, "tpms_attest_hex", 1024)?;
    let _ = TpmsAttestQuote::from_bytes(&raw_attest)?;
    let _ = decode_hex_fixed::<32>(&file.signature_r_hex, "signature_r_hex")?;
    let _ = decode_hex_fixed::<32>(&file.signature_s_hex, "signature_s_hex")?;
    let mut bytes = serde_json::to_vec_pretty(file)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o644)
}

pub fn load_tpm2_quote_attestation_file(
    path: &Path,
) -> Result<Tpm2QuoteAttestationFileV1, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_TPM2_FILE_BYTES)?;
    let parsed: Tpm2QuoteAttestationFileV1 = serde_json::from_str(&raw)?;
    if parsed.schema != TPM2_QUOTE_ATTESTATION_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported TPM2 quote attestation schema: expected {TPM2_QUOTE_ATTESTATION_SCHEMA_V1}, got {}",
            parsed.schema
        )));
    }
    if let Some(ref kid) = parsed.key_id {
        validate_key_id(kid)?;
    }
    if let Some(ref did) = parsed.device_id {
        validate_key_id(did)?;
    }
    Ok(parsed)
}

pub fn save_tpm2_public_key_file(
    path: &Path,
    file: &Tpm2PublicKeyFileV1,
) -> Result<(), PresignError> {
    if file.schema != TPM2_PUBLIC_KEY_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported TPM2 public key schema: {}",
            file.schema
        )));
    }
    validate_key_id(&file.key_id)?;
    validate_key_id(&file.device_id)?;
    let sec1 = decode_hex_fixed::<65>(&file.ak_public_key_sec1_hex, "ak_public_key_sec1_hex")?;
    validate_uncompressed_p256_sec1(&sec1)?;
    if let Some(handle) = file.persistent_handle {
        validate_persistent_handle(handle)?;
    }
    if let Some(ref pcr_hex) = file.expected_pcr_digest_sha256 {
        let _ = decode_hex_fixed::<32>(pcr_hex, "expected_pcr_digest_sha256")?;
    }
    let mut bytes = serde_json::to_vec_pretty(file)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o644)
}

/// Load a pinned TPM2 P-256 Attestation Key from `veil-tpm2-pubkey-v1` (requiring an explicit
/// `provisioned_evidence_tier`).
pub fn load_tpm2_public_key_file(path: &Path) -> Result<PinnedTpm2AkKey, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_TPM2_FILE_BYTES)?;
    let v: serde_json::Value = serde_json::from_str(&raw)?;
    let schema = v
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| PresignError::InvalidField("missing public key schema field".to_owned()))?;

    if schema == TPM2_PUBLIC_KEY_SCHEMA_V1 {
        let parsed: Tpm2PublicKeyFileV1 = serde_json::from_str(&raw)?;
        parsed.to_pinned_ak_key()
    } else if schema == LINUX_HW_PUBLIC_KEY_SCHEMA_V1 {
        Err(PresignError::AttestationPolicyViolation(
            "legacy veil-linux-hw-pubkey-v1 lacks provisioned_evidence_tier; use veil-tpm2-pubkey-v1"
                .to_owned(),
        ))
    } else {
        Err(PresignError::InvalidField(format!(
            "unsupported TPM2 public key schema: {schema}"
        )))
    }
}

pub fn verify_tpm2_quote_attestation_struct(
    attestation: &Tpm2QuoteAttestationFileV1,
    pinned_key: &PinnedTpm2AkKey,
    expected_extra_data: &[u8; 32],
    expected_pcr_digest: &[u8; 32],
    expected_pcr_selection: PcrSelectionSha256,
) -> Result<Tpm2QuoteVerificationReport, PresignError> {
    if attestation.schema != TPM2_QUOTE_ATTESTATION_SCHEMA_V1 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported TPM2 quote attestation schema: {}",
            attestation.schema
        )));
    }
    if attestation.evidence_tier != pinned_key.provisioned_evidence_tier {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2 quote evidence_tier mismatch: claimed {}, pinned provisioned_evidence_tier {}",
            attestation.evidence_tier, pinned_key.provisioned_evidence_tier
        )));
    }
    if let Some(ref kid) = attestation.key_id {
        validate_key_id(kid)?;
        if kid != &pinned_key.key_id {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2 quote key_id mismatch: expected {}, got {kid}",
                pinned_key.key_id
            )));
        }
    }
    if let Some(ref did) = attestation.device_id {
        validate_key_id(did)?;
        if did != &pinned_key.device_id {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2 quote device_id mismatch: expected {}, got {did}",
                pinned_key.device_id
            )));
        }
    }
    if let Some(ref pinned_pcr) = pinned_key.expected_pcr_digest_sha256 {
        if !ct_eq_32(pinned_pcr, expected_pcr_digest) {
            return Err(PresignError::AttestationPolicyViolation(
                "pinned public key expected_pcr_digest_sha256 conflicts with expected_pcr_digest"
                    .to_owned(),
            ));
        }
    }
    let tpms_bytes =
        decode_hex_bounded_lower(&attestation.tpms_attest_hex, "tpms_attest_hex", 1024).map_err(
            |e| PresignError::AttestationPolicyViolation(format!("invalid tpms_attest_hex: {e}")),
        )?;
    let sig_r =
        decode_hex_fixed::<32>(&attestation.signature_r_hex, "signature_r_hex").map_err(|e| {
            PresignError::AttestationPolicyViolation(format!("invalid signature_r_hex: {e}"))
        })?;
    let sig_s =
        decode_hex_fixed::<32>(&attestation.signature_s_hex, "signature_s_hex").map_err(|e| {
            PresignError::AttestationPolicyViolation(format!("invalid signature_s_hex: {e}"))
        })?;
    verify_tpm2_quote_attestation(
        &tpms_bytes,
        &sig_r,
        &sig_s,
        &pinned_key.ak_public_key_sec1,
        expected_extra_data,
        expected_pcr_digest,
        expected_pcr_selection,
        pinned_key.provisioned_evidence_tier,
    )
}

// ============================================================================
// Tpm2Transport Trait & 3 Tiered Implementations
// ============================================================================

pub trait Tpm2Transport {
    fn evidence_tier(&self) -> EvidenceTier;
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError>;
}

pub fn tpm2_get_capability(
    transport: &mut dyn Tpm2Transport,
    capability: u32,
    property: u32,
    property_count: u32,
) -> Result<(EvidenceTier, Tpm2CapabilityResponse), PresignError> {
    let cmd = build_tpm2_get_capability_command(capability, property, property_count)?;
    let resp = transport.transmit(&cmd)?;
    let parsed = parse_tpm2_get_capability_response(&resp)?;
    if parsed.capability != capability {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_GetCapability response capability 0x{:08x} does not match requested 0x{capability:08x}",
            parsed.capability
        )));
    }
    Ok((transport.evidence_tier(), parsed))
}

pub fn tpm2_pcr_read(
    transport: &mut dyn Tpm2Transport,
    selection: PcrSelectionSha256,
) -> Result<(EvidenceTier, Tpm2PcrReadResponse), PresignError> {
    let cmd = build_tpm2_pcr_read_command(selection)?;
    let resp = transport.transmit(&cmd)?;
    let parsed = parse_tpm2_pcr_read_response(&resp)?;
    if parsed.selection != selection {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_PCR_Read response PCR selection {:?} does not match requested {:?}",
            parsed.selection.selected_indices(),
            selection.selected_indices()
        )));
    }
    Ok((transport.evidence_tier(), parsed))
}

pub fn tpm2_read_public(
    transport: &mut dyn Tpm2Transport,
    persistent_handle: u32,
) -> Result<(EvidenceTier, Tpm2ReadPublicResponse), PresignError> {
    let cmd = build_tpm2_read_public_command(persistent_handle)?;
    let resp = transport.transmit(&cmd)?;
    let parsed = parse_tpm2_read_public_response(&resp)?;
    Ok((transport.evidence_tier(), parsed))
}

pub fn tpm2_quote_for_handle(
    transport: &mut dyn Tpm2Transport,
    sign_handle: u32,
    extra_data: &[u8; 32],
    selection: PcrSelectionSha256,
) -> Result<(EvidenceTier, Tpm2QuoteResponse), PresignError> {
    let cmd = build_tpm2_quote_command_for_handle(sign_handle, extra_data, selection)?;
    let resp = transport.transmit(&cmd)?;
    let parsed = parse_tpm2_quote_response(&resp)?;
    if parsed.attest.quote_info.pcr_select != selection {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_Quote response PCR selection {:?} does not match requested {:?}",
            parsed.attest.quote_info.pcr_select.selected_indices(),
            selection.selected_indices()
        )));
    }
    if !ct_eq_slice(&parsed.attest.extra_data, extra_data) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_Quote response extraData does not match requested extraData".to_owned(),
        ));
    }
    Ok((transport.evidence_tier(), parsed))
}

pub fn tpm2_quote(
    transport: &mut dyn Tpm2Transport,
    sign_handle: u32,
    extra_data: &[u8; 32],
    selection: PcrSelectionSha256,
) -> Result<(EvidenceTier, Tpm2QuoteResponse), PresignError> {
    validate_persistent_handle(sign_handle)?;
    tpm2_quote_for_handle(transport, sign_handle, extra_data, selection)
}

pub fn tpm2_create_primary_p256_ak(
    transport: &mut dyn Tpm2Transport,
    hierarchy: Tpm2TransientHierarchy,
) -> Result<(EvidenceTier, Tpm2CreatePrimaryResponse), PresignError> {
    let cmd = build_tpm2_create_primary_p256_ak_command(hierarchy.handle())?;
    let resp = transport.transmit(&cmd)?;
    let parsed = match parse_tpm2_create_primary_response(&resp) {
        Ok(parsed) => parsed,
        Err(e) => {
            if let Ok(hdr) = Tpm2Header::parse_exact_frame(&resp) {
                if hdr.code == TPM_RC_SUCCESS && hdr.tag == TPM_ST_SESSIONS && resp.len() >= 14 {
                    let h = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
                    if validate_transient_handle(h).is_ok() {
                        let _ = tpm2_flush_context(transport, h);
                    }
                }
            }
            return Err(e);
        }
    };
    if parsed.creation_ticket_hierarchy != hierarchy.handle() {
        let _ = tpm2_flush_context(transport, parsed.transient_handle);
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_CreatePrimary creationTicket hierarchy 0x{:08x} does not match requested 0x{:08x}",
            parsed.creation_ticket_hierarchy,
            hierarchy.handle()
        )));
    }
    Ok((transport.evidence_tier(), parsed))
}

pub fn tpm2_flush_context(
    transport: &mut dyn Tpm2Transport,
    transient_handle: u32,
) -> Result<EvidenceTier, PresignError> {
    let cmd = build_tpm2_flush_context_command(transient_handle)?;
    let resp = transport.transmit(&cmd)?;
    parse_tpm2_flush_context_response(&resp)?;
    Ok(transport.evidence_tier())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2TransientQuoteResult {
    pub evidence_tier: EvidenceTier,
    pub hierarchy: Tpm2TransientHierarchy,
    pub capability: Tpm2CapabilityProbeReport,
    pub pcr_update_counter: u32,
    pub pcr_indices: Vec<u8>,
    pub pcr_values_sha256: Vec<String>,
    pub expected_pcr_digest_sha256: String,
    pub extra_data_hex: String,
    pub transient_handle_hex: String,
    pub ak_object_attributes_hex: String,
    pub ak_public_key_sec1_hex: String,
    pub ak_name_hex: String,
    pub signature_normalized_low_s: bool,
    pub transient_handle_flushed: bool,
    pub nv_written: bool,
    pub residual_handles: u32,
    pub pcr_tamper_rejected: bool,
    pub verification: Tpm2QuoteVerificationReport,
    pub attestation: Tpm2QuoteAttestationFileV1,
    pub public_key: Tpm2PublicKeyFileV1,
}

struct TransientHandleGuard<'a> {
    transport: &'a mut dyn Tpm2Transport,
    handle: Option<u32>,
}

impl<'a> TransientHandleGuard<'a> {
    fn new(transport: &'a mut dyn Tpm2Transport, handle: u32) -> Self {
        Self {
            transport,
            handle: Some(handle),
        }
    }

    fn flush(mut self) -> Result<(), PresignError> {
        if let Some(h) = self.handle.take() {
            tpm2_flush_context(self.transport, h)?;
        }
        Ok(())
    }
}

impl Drop for TransientHandleGuard<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = tpm2_flush_context(self.transport, h);
        }
    }
}

/// Execute an NV-safe transient-handle TPM 2.0 Quote attestation lifecycle with RAII cleanup:
/// 1. Query capabilities (`TPM2_GetCapability`)
/// 2. Read SHA-256 PCR values (`TPM2_PCR_Read`, chunked at <= 8 PCRs per call for hardware compatibility)
///    and compute expected `pcr_digest = SHA-256(concat(pcr_values))`
/// 3. Create transient restricted P-256 signing AK (`TPM2_CreatePrimary`)
/// 4. Execute `TPM2_Quote` using the transient handle
/// 5. Unconditionally execute `TPM2_FlushContext(transient_handle)` before returning (whether Quote succeeded or failed)
/// 6. Normalize hardware ECDSA high-S if needed, verify via `verify_tpm2_quote_attestation`,
///    and self-test that a 1-bit flip in `expected_pcr_digest` is rejected.
pub fn execute_transient_attestation_quote(
    transport: &mut dyn Tpm2Transport,
    hierarchy: Tpm2TransientHierarchy,
    extra_data: &[u8; 32],
    selection: PcrSelectionSha256,
) -> Result<Tpm2TransientQuoteResult, PresignError> {
    let _ = PcrSelectionSha256::from_mask(selection.mask())?;
    let evidence_tier = transport.evidence_tier();

    // 1. Capabilities
    let capability = probe_capabilities_on_transport(transport)?;
    if capability.sha256_pcr_bank_present == Some(false) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2 device reports no active SHA-256 PCR bank".to_owned(),
        ));
    }

    // 2. Read selected SHA-256 PCR values (<= 8 per TPM2_PCR_Read call per TCG Part 3)
    let indices = selection.selected_indices();
    let mut pcr_update_counter: Option<u32> = None;
    let mut pcr_digests: Vec<[u8; 32]> = Vec::with_capacity(indices.len());
    for chunk in indices.chunks(8) {
        let chunk_sel = PcrSelectionSha256::from_pcr_indices(chunk)?;
        let (_, pcr_resp) = tpm2_pcr_read(transport, chunk_sel)?;
        match pcr_update_counter {
            None => pcr_update_counter = Some(pcr_resp.pcr_update_counter),
            Some(prev) if prev == pcr_resp.pcr_update_counter => {}
            Some(prev) => {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "TPM2 PCR update counter changed mid-read ({prev} -> {})",
                    pcr_resp.pcr_update_counter
                )));
            }
        }
        pcr_digests.extend(pcr_resp.digests);
    }
    let pcr_update_counter = pcr_update_counter.unwrap_or(0);
    let mut composite_hasher = Sha256::new();
    for digest in &pcr_digests {
        composite_hasher.update(digest);
    }
    let expected_pcr_digest: [u8; 32] = composite_hasher.finalize().into();

    // 3. Create transient P-256 restricted signing AK
    let (_, created) = tpm2_create_primary_p256_ak(transport, hierarchy)?;
    let transient_handle = created.transient_handle;

    // 4 & 5. Quote under RAII guard and unconditionally FlushContext before returning
    let (quote_res, flush_res) = {
        let guard = TransientHandleGuard::new(transport, transient_handle);
        let q = tpm2_quote_for_handle(guard.transport, transient_handle, extra_data, selection);
        let f = guard.flush();
        (q, f)
    };

    let quote_resp = match (quote_res, flush_res) {
        (Ok((_, q)), Ok(())) => q,
        (Err(q_err), Ok(())) => return Err(q_err),
        (Ok(_), Err(f_err)) => {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2_FlushContext failed after transient Quote for handle 0x{transient_handle:08x}: {f_err}"
            )));
        }
        (Err(q_err), Err(f_err)) => {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "TPM2 transient Quote failed ({q_err}) AND TPM2_FlushContext failed ({f_err})"
            )));
        }
    };

    // 5b. Query TPM_CAP_HANDLES (TPM_HT_TRANSIENT_MIN) to verify our handle is flushed
    //     and measure the actual residual transient handle count on the transport.
    let (_, handles_resp) =
        tpm2_get_capability(transport, TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16)?;
    if handles_resp.more_data {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_GetCapability(TPM_CAP_HANDLES) returned truncated handle list (moreData=true)"
                .to_owned(),
        ));
    }
    let active_handles = match handles_resp.data {
        Tpm2CapabilityData::Handles(handles) => handles,
        _ => {
            return Err(PresignError::AttestationPolicyViolation(
                "TPM2_GetCapability(TPM_CAP_HANDLES) returned non-handle capability data"
                    .to_owned(),
            ));
        }
    };
    if active_handles.contains(&transient_handle) {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2 transient handle 0x{transient_handle:08x} still present in TPM_CAP_HANDLES after FlushContext"
        )));
    }
    let residual_handles = u32::try_from(active_handles.len()).map_err(|_| {
        PresignError::AttestationPolicyViolation(
            "TPM_CAP_HANDLES residual handle count overflow".to_owned(),
        )
    })?;

    // 6. Normalize raw hardware high-S if needed, verify Quote fail-closed, and run 1-bit PCR tamper self-test
    let raw_sig = P256Signature::from_scalars(quote_resp.signature_r, quote_resp.signature_s)
        .map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid P-256 ECDSA (r, s) scalars in transient TPM2 Quote: {e}"
            ))
        })?;
    let normalized_sig = raw_sig.normalize_s();
    let signature_normalized_low_s = !ct_eq_slice(
        raw_sig.to_bytes().as_slice(),
        normalized_sig.to_bytes().as_slice(),
    );
    let norm_bytes = normalized_sig.to_bytes();
    let mut sig_r = [0u8; 32];
    let mut sig_s = [0u8; 32];
    sig_r.copy_from_slice(&norm_bytes[0..32]);
    sig_s.copy_from_slice(&norm_bytes[32..64]);

    let verification = verify_tpm2_quote_attestation(
        &quote_resp.tpms_attest_bytes,
        &sig_r,
        &sig_s,
        &created.public_key_sec1,
        extra_data,
        &expected_pcr_digest,
        selection,
        evidence_tier,
    )?;

    let mut tampered_pcr_digest = expected_pcr_digest;
    tampered_pcr_digest[0] ^= 0x01;
    let pcr_tamper_rejected = verify_tpm2_quote_attestation(
        &quote_resp.tpms_attest_bytes,
        &sig_r,
        &sig_s,
        &created.public_key_sec1,
        extra_data,
        &tampered_pcr_digest,
        selection,
        evidence_tier,
    )
    .is_err();
    if !pcr_tamper_rejected {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2 transient quote 1-bit PCR tamper self-test unexpectedly succeeded".to_owned(),
        ));
    }

    let ak_fp = encode_hex(&sha256_bytes(&created.public_key_sec1));
    let key_id = format!("tpm2-transient-{}-{}", hierarchy.as_str(), &ak_fp[..16]);
    let device_id = format!("tpm2-{}", evidence_tier.as_str().replace('_', "-"));
    let expected_pcr_digest_sha256 = encode_hex(&expected_pcr_digest);
    let ak_public_key_sec1_hex = encode_hex(&created.public_key_sec1);

    let attestation = Tpm2QuoteAttestationFileV1 {
        schema: TPM2_QUOTE_ATTESTATION_SCHEMA_V1.to_owned(),
        evidence_tier,
        key_id: Some(key_id.clone()),
        device_id: Some(device_id.clone()),
        tpms_attest_hex: encode_hex(&quote_resp.tpms_attest_bytes),
        signature_r_hex: encode_hex(&sig_r),
        signature_s_hex: encode_hex(&sig_s),
    };
    let public_key = Tpm2PublicKeyFileV1 {
        schema: TPM2_PUBLIC_KEY_SCHEMA_V1.to_owned(),
        key_id,
        device_id,
        provisioned_evidence_tier: evidence_tier,
        ak_public_key_sec1_hex: ak_public_key_sec1_hex.clone(),
        persistent_handle: None,
        expected_pcr_digest_sha256: Some(expected_pcr_digest_sha256.clone()),
    };

    Ok(Tpm2TransientQuoteResult {
        evidence_tier,
        hierarchy,
        capability,
        pcr_update_counter,
        pcr_indices: indices,
        pcr_values_sha256: pcr_digests.iter().map(|d| encode_hex(d)).collect(),
        expected_pcr_digest_sha256,
        extra_data_hex: encode_hex(extra_data),
        transient_handle_hex: format!("0x{transient_handle:08x}"),
        ak_object_attributes_hex: format!("0x{:08x}", created.object_attributes),
        ak_public_key_sec1_hex,
        ak_name_hex: encode_hex(&created.name),
        signature_normalized_low_s,
        transient_handle_flushed: true,
        nv_written: false,
        residual_handles,
        pcr_tamper_rejected,
        verification,
        attestation,
        public_key,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2CapabilityProbeReport {
    pub target_device: String,
    pub attempted: bool,
    pub accessible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_tier: Option<EvidenceTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_indicator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_version_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_pcr_bank_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Strictly read-only capability probe for `/dev/tpmrm0` (`EvidenceTier::Tier1PhysicalHardware`).
///
/// Safety invariants:
/// - Rejects any command other than a 22-byte `TPM2_CC_GetCapability` (`TPM_ST_NO_SESSIONS`)
///   BEFORE touching the filesystem.
/// - Refuses symlinks and regular files (requires an actual character device on Linux).
/// - Never creates or truncates files, and never sends state-mutating TPM commands.
#[derive(Debug, Clone)]
pub struct ReadOnlyDeviceTpm2Probe {
    device_path: PathBuf,
}

impl Default for ReadOnlyDeviceTpm2Probe {
    fn default() -> Self {
        Self {
            device_path: PathBuf::from(DEFAULT_TPMRM_DEVICE_PATH),
        }
    }
}

impl ReadOnlyDeviceTpm2Probe {
    pub fn validate_tpmrm_device_path(path: &Path) -> Result<(), PresignError> {
        let Some(raw) = path.to_str() else {
            return Err(PresignError::UnsafeTarget(
                "TPM2 resource-manager device path must be valid UTF-8 matching /dev/tpmrm[0-9]+"
                    .to_owned(),
            ));
        };
        let Some(suffix) = raw.strip_prefix("/dev/tpmrm") else {
            return Err(PresignError::UnsafeTarget(format!(
                "refusing non-tpmrm device path '{raw}' (only /dev/tpmrm[0-9]+ is permitted)"
            )));
        };
        if suffix.is_empty() || suffix.len() > 10 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PresignError::UnsafeTarget(format!(
                "refusing invalid TPM2 resource-manager device path '{raw}' (only /dev/tpmrm[0-9]+ is permitted)"
            )));
        }
        Ok(())
    }

    pub fn new(device_path: impl Into<PathBuf>) -> Result<Self, PresignError> {
        let device_path = device_path.into();
        Self::validate_tpmrm_device_path(&device_path)?;
        Ok(Self { device_path })
    }

    pub fn device_path(&self) -> &Path {
        &self.device_path
    }

    fn validate_read_only_getcap_command(command: &[u8]) -> Result<(), PresignError> {
        let hdr = Tpm2Header::parse_exact_frame(command)?;
        if hdr.tag != TPM_ST_NO_SESSIONS || hdr.code != TPM2_CC_GET_CAPABILITY || hdr.size != 22 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "ReadOnlyDeviceTpm2Probe strictly forbids command 0x{:08x} (only 22-byte TPM2_CC_GetCapability is allowed)",
                hdr.code
            )));
        }
        let mut cur = Tpm2Cursor::new(&command[TPM2_HEADER_BYTES..]);
        let cap = cur.read_u32()?;
        let prop = cur.read_u32()?;
        let count = cur.read_u32()?;
        cur.finish_empty("TPM2_GetCapability command")?;
        let cap_allowed = match cap {
            TPM_CAP_TPM_PROPERTIES | TPM_CAP_PCRS => true,
            TPM_CAP_HANDLES => prop == TPM_HT_TRANSIENT_MIN,
            _ => false,
        };
        if !cap_allowed || count == 0 || count > MAX_CAPABILITY_PROPERTIES {
            return Err(PresignError::AttestationPolicyViolation(
                "ReadOnlyDeviceTpm2Probe rejected unsupported GetCapability parameters".to_owned(),
            ));
        }
        Ok(())
    }

    /// Execute a strictly read-only capability query and return an honest structured report
    /// (failing closed without claiming `Tier1PhysicalHardware` whenever absent or inaccessible).
    pub fn probe_capabilities(&mut self) -> Tpm2CapabilityProbeReport {
        let target = self.device_path.display().to_string();
        match probe_capabilities_on_transport(self) {
            Ok(mut rep) => {
                rep.target_device = target;
                rep
            }
            Err(err) => Tpm2CapabilityProbeReport {
                target_device: target,
                attempted: true,
                accessible: false,
                evidence_tier: None,
                family_indicator: None,
                manufacturer_id_hex: None,
                firmware_version_hex: None,
                sha256_pcr_bank_present: None,
                failure_reason: Some(err.to_string()),
            },
        }
    }
}

pub fn probe_capabilities_on_transport(
    transport: &mut dyn Tpm2Transport,
) -> Result<Tpm2CapabilityProbeReport, PresignError> {
    let (tier, props_resp) =
        tpm2_get_capability(transport, TPM_CAP_TPM_PROPERTIES, TPM_PT_FIXED, 16)?;
    let (_, pcrs_resp) = tpm2_get_capability(transport, TPM_CAP_PCRS, 0, 8)?;

    let mut family_indicator = None;
    let mut manufacturer_id_hex = None;
    let mut fw1: Option<u32> = None;
    let mut fw2: Option<u32> = None;

    if let Tpm2CapabilityData::TpmProperties(props) = props_resp.data {
        for p in props {
            match p.property {
                TPM_PT_FAMILY_INDICATOR => {
                    let bytes = p.value.to_be_bytes();
                    let trimmed: Vec<u8> = bytes
                        .iter()
                        .copied()
                        .take_while(|&b| b != 0)
                        .filter(|b| b.is_ascii_graphic())
                        .collect();
                    family_indicator = Some(String::from_utf8_lossy(&trimmed).into_owned());
                }
                TPM_PT_MANUFACTURER => {
                    manufacturer_id_hex = Some(encode_hex(&p.value.to_be_bytes()));
                }
                TPM_PT_FIRMWARE_VERSION_1 => fw1 = Some(p.value),
                TPM_PT_FIRMWARE_VERSION_2 => fw2 = Some(p.value),
                _ => {}
            }
        }
    }

    let firmware_version_hex = match (fw1, fw2) {
        (Some(hi), Some(lo)) => {
            let combined = (u64::from(hi) << 32) | u64::from(lo);
            Some(encode_hex(&combined.to_be_bytes()))
        }
        (Some(hi), None) => Some(encode_hex(&hi.to_be_bytes())),
        _ => None,
    };

    let sha256_pcr_bank_present = match pcrs_resp.data {
        Tpm2CapabilityData::Pcrs(banks) => Some(
            banks
                .iter()
                .any(|(alg, mask)| *alg == TPM_ALG_SHA256 && mask.iter().any(|&b| b != 0)),
        ),
        _ => None,
    };

    Ok(Tpm2CapabilityProbeReport {
        target_device: "transport".to_owned(),
        attempted: true,
        accessible: true,
        evidence_tier: Some(tier),
        family_indicator,
        manufacturer_id_hex,
        firmware_version_hex,
        sha256_pcr_bank_present,
        failure_reason: None,
    })
}

impl Tpm2Transport for ReadOnlyDeviceTpm2Probe {
    fn evidence_tier(&self) -> EvidenceTier {
        EvidenceTier::Tier1PhysicalHardware
    }

    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
        Self::validate_read_only_getcap_command(command)?;
        Self::validate_tpmrm_device_path(&self.device_path)?;

        let meta = fs::symlink_metadata(&self.device_path).map_err(|e| {
            PresignError::UnsafeTarget(format!(
                "TPM2 device {} absent or inaccessible: {e}",
                self.device_path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(PresignError::UnsafeTarget(format!(
                "refusing symlink TPM2 device path: {}",
                self.device_path.display()
            )));
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
            if !meta.file_type().is_char_device() {
                return Err(PresignError::UnsafeTarget(format!(
                    "TPM2 device path is not a character device: {}",
                    self.device_path.display()
                )));
            }
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&self.device_path)
                .map_err(|e| {
                    PresignError::UnsafeTarget(format!(
                        "cannot open TPM2 character device {} for read-only capability query: {e}",
                        self.device_path.display()
                    ))
                })?;
            let fmeta = file.metadata()?;
            if !fmeta.file_type().is_char_device() {
                return Err(PresignError::UnsafeTarget(
                    "opened TPM2 descriptor is not a character device".to_owned(),
                ));
            }
            file.write_all(command)?;
            let mut resp = vec![0u8; MAX_TPM2_FRAME_BYTES];
            let n = file.read(&mut resp)?;
            if n < TPM2_HEADER_BYTES {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "short TPM2 response from {}: {n} bytes",
                    self.device_path.display()
                )));
            }
            resp.truncate(n);
            let _ = Tpm2Header::parse_exact_frame(&resp)?;
            Ok(resp)
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(PresignError::UnsafeTarget(format!(
                "physical /dev/tpmrm0 capability probe is only supported on Linux (current OS: {})",
                std::env::consts::OS
            )))
        }
    }
}

/// NV-safe pure-Rust TPM 2.0 resource-manager transport for `/dev/tpmrm[0-9]+`
/// (`EvidenceTier::Tier1PhysicalHardware`, `#![forbid(unsafe_code)]`).
///
/// Safety invariants:
/// - Enforces `is_nv_safe_tpm2_command` BEFORE touching the filesystem or device fd,
///   permitting ONLY `GetCapability`, `PCR_Read`, `ReadPublic`, `CreatePrimary`, `Quote`,
///   and `FlushContext`.
/// - Restricts `CreatePrimary` to `TPM_RH_NULL` or `TPM_RH_OWNER` and `FlushContext` strictly
///   to transient handles (`0x8000_0000..=0x80FF_FFFF`).
/// - Refuses symlinks and non-`/dev/tpmrm[0-9]+` paths, opening Linux char devices with `O_NOFOLLOW`.
/// - Keeps a single `/dev/tpmrm*` file descriptor open across commands on this transport instance
///   so transient objects remain resident in the kernel resource manager until `TPM2_FlushContext`,
///   and automatically flushes any remaining kernel-managed transient objects when dropped.
#[derive(Debug)]
pub struct NvSafeDeviceTpm2Transport {
    device_path: PathBuf,
    #[cfg(target_os = "linux")]
    file: Option<fs::File>,
}

impl Default for NvSafeDeviceTpm2Transport {
    fn default() -> Self {
        Self {
            device_path: PathBuf::from(DEFAULT_TPMRM_DEVICE_PATH),
            #[cfg(target_os = "linux")]
            file: None,
        }
    }
}

impl NvSafeDeviceTpm2Transport {
    pub fn new(device_path: impl Into<PathBuf>) -> Result<Self, PresignError> {
        let device_path = device_path.into();
        ReadOnlyDeviceTpm2Probe::validate_tpmrm_device_path(&device_path)?;
        Ok(Self {
            device_path,
            #[cfg(target_os = "linux")]
            file: None,
        })
    }

    pub fn device_path(&self) -> &Path {
        &self.device_path
    }

    pub fn validate_nv_safe_command(command: &[u8]) -> Result<(), PresignError> {
        let hdr = Tpm2Header::parse_exact_frame(command)?;
        if !is_nv_safe_tpm2_command(hdr.code) {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "NvSafeDeviceTpm2Transport strictly forbids command 0x{:08x} (only NV-safe allowlisted TPM2 commands are permitted)",
                hdr.code
            )));
        }
        let mut cur = Tpm2Cursor::new(&command[TPM2_HEADER_BYTES..]);
        match hdr.code {
            TPM2_CC_GET_CAPABILITY => {
                ReadOnlyDeviceTpm2Probe::validate_read_only_getcap_command(command)?;
            }
            TPM2_CC_PCR_READ => {
                if hdr.tag != TPM_ST_NO_SESSIONS {
                    return Err(PresignError::AttestationPolicyViolation(
                        "NvSafeDeviceTpm2Transport requires TPM_ST_NO_SESSIONS for TPM2_PCR_Read"
                            .to_owned(),
                    ));
                }
                let _ = PcrSelectionSha256::parse_tpml(&mut cur)?;
                cur.finish_empty("TPM2_PCR_Read command")?;
            }
            TPM2_CC_READ_PUBLIC => {
                if hdr.tag != TPM_ST_NO_SESSIONS || hdr.size != 14 {
                    return Err(PresignError::AttestationPolicyViolation(
                        "NvSafeDeviceTpm2Transport requires 14-byte TPM_ST_NO_SESSIONS frame for TPM2_ReadPublic"
                            .to_owned(),
                    ));
                }
                let handle = cur.read_u32()?;
                validate_sign_handle(handle)?;
                cur.finish_empty("TPM2_ReadPublic command")?;
            }
            TPM2_CC_CREATE_PRIMARY => {
                if hdr.tag != TPM_ST_SESSIONS {
                    return Err(PresignError::AttestationPolicyViolation(
                        "NvSafeDeviceTpm2Transport requires TPM_ST_SESSIONS for TPM2_CreatePrimary"
                            .to_owned(),
                    ));
                }
                let hierarchy = cur.read_u32()?;
                validate_transient_primary_hierarchy(hierarchy)?;
            }
            TPM2_CC_QUOTE => {
                if hdr.tag != TPM_ST_SESSIONS {
                    return Err(PresignError::AttestationPolicyViolation(
                        "NvSafeDeviceTpm2Transport requires TPM_ST_SESSIONS for TPM2_Quote"
                            .to_owned(),
                    ));
                }
                let sign_handle = cur.read_u32()?;
                validate_sign_handle(sign_handle)?;
            }
            TPM2_CC_FLUSH_CONTEXT => {
                if hdr.tag != TPM_ST_NO_SESSIONS || hdr.size != 14 {
                    return Err(PresignError::AttestationPolicyViolation(
                        "NvSafeDeviceTpm2Transport requires 14-byte TPM_ST_NO_SESSIONS frame for TPM2_FlushContext"
                            .to_owned(),
                    ));
                }
                let flush_handle = cur.read_u32()?;
                validate_transient_handle(flush_handle)?;
                cur.finish_empty("TPM2_FlushContext command")?;
            }
            _ => unreachable!("guarded by is_nv_safe_tpm2_command"),
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn ensure_open(&mut self) -> Result<&mut fs::File, PresignError> {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        if self.file.is_none() {
            let meta = fs::symlink_metadata(&self.device_path).map_err(|e| {
                PresignError::UnsafeTarget(format!(
                    "TPM2 device {} absent or inaccessible: {e}",
                    self.device_path.display()
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(PresignError::UnsafeTarget(format!(
                    "refusing symlink TPM2 device path: {}",
                    self.device_path.display()
                )));
            }
            if !meta.file_type().is_char_device() {
                return Err(PresignError::UnsafeTarget(format!(
                    "TPM2 device path is not a character device: {}",
                    self.device_path.display()
                )));
            }
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&self.device_path)
                .map_err(|e| {
                    PresignError::UnsafeTarget(format!(
                        "cannot open TPM2 character device {} for NV-safe session: {e}",
                        self.device_path.display()
                    ))
                })?;
            let fmeta = file.metadata()?;
            if !fmeta.file_type().is_char_device() {
                return Err(PresignError::UnsafeTarget(
                    "opened TPM2 descriptor is not a character device".to_owned(),
                ));
            }
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("opened TPM2 file handle"))
    }
}

impl Tpm2Transport for NvSafeDeviceTpm2Transport {
    fn evidence_tier(&self) -> EvidenceTier {
        EvidenceTier::Tier1PhysicalHardware
    }

    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
        Self::validate_nv_safe_command(command)?;
        ReadOnlyDeviceTpm2Probe::validate_tpmrm_device_path(&self.device_path)?;

        #[cfg(target_os = "linux")]
        {
            let device_display = self.device_path.display().to_string();
            let result = (|| -> Result<Vec<u8>, PresignError> {
                let file = self.ensure_open()?;
                file.write_all(command)?;
                let mut resp = vec![0u8; MAX_TPM2_FRAME_BYTES];
                let n = loop {
                    match file.read(&mut resp) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(PresignError::Io(e)),
                    }
                };
                if n < TPM2_HEADER_BYTES {
                    return Err(PresignError::AttestationPolicyViolation(format!(
                        "short TPM2 response from {device_display}: {n} bytes"
                    )));
                }
                let hdr = Tpm2Header::parse_prefix(&resp[..n])?;
                let expected_len = hdr.size as usize;
                let mut total_read = n;
                while total_read < expected_len {
                    match file.read(&mut resp[total_read..expected_len]) {
                        Ok(0) => {
                            return Err(PresignError::AttestationPolicyViolation(format!(
                                "truncated TPM2 response from {device_display}: read {total_read} of {expected_len} bytes"
                            )));
                        }
                        Ok(more) => total_read += more,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(PresignError::Io(e)),
                    }
                }
                resp.truncate(total_read);
                let _ = Tpm2Header::parse_exact_frame(&resp)?;
                Ok(resp)
            })();
            if matches!(result, Err(PresignError::Io(_))) {
                self.file = None;
            }
            result
        }

        #[cfg(not(target_os = "linux"))]
        {
            let meta = fs::symlink_metadata(&self.device_path).map_err(|e| {
                PresignError::UnsafeTarget(format!(
                    "TPM2 device {} absent or inaccessible: {e}",
                    self.device_path.display()
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(PresignError::UnsafeTarget(format!(
                    "refusing symlink TPM2 device path: {}",
                    self.device_path.display()
                )));
            }
            Err(PresignError::UnsafeTarget(format!(
                "physical /dev/tpmrm0 NV-safe transport is only supported on Linux (current OS: {})",
                std::env::consts::OS
            )))
        }
    }
}

enum TpmSocketStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl TpmSocketStream {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), PresignError> {
        match self {
            Self::Tcp(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
            }
        }
        Ok(())
    }

    fn write_all_deadline(
        &mut self,
        mut buf: &[u8],
        deadline: Instant,
    ) -> Result<(), PresignError> {
        while !buf.is_empty() {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    PresignError::ExternalSigner("TPM2 socket write timed out".to_owned())
                })?;
            if rem.is_zero() {
                return Err(PresignError::ExternalSigner(
                    "TPM2 socket write timed out".to_owned(),
                ));
            }
            let _ = self.set_timeouts(rem);
            let res = match self {
                Self::Tcp(s) => s.write(buf),
                #[cfg(unix)]
                Self::Unix(s) => s.write(buf),
            };
            match res {
                Ok(0) => {
                    return Err(PresignError::ExternalSigner(
                        "TPM2 socket closed during command write".to_owned(),
                    ))
                }
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    return Err(PresignError::ExternalSigner(
                        "TPM2 socket write timed out".to_owned(),
                    ))
                }
                Err(e) => return Err(PresignError::Io(e)),
            }
        }
        Ok(())
    }

    fn read_exact_deadline(
        &mut self,
        mut buf: &mut [u8],
        deadline: Instant,
    ) -> Result<(), PresignError> {
        while !buf.is_empty() {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    PresignError::ExternalSigner("TPM2 socket read timed out".to_owned())
                })?;
            if rem.is_zero() {
                return Err(PresignError::ExternalSigner(
                    "TPM2 socket read timed out".to_owned(),
                ));
            }
            let _ = self.set_timeouts(rem);
            let res = match self {
                Self::Tcp(s) => s.read(buf),
                #[cfg(unix)]
                Self::Unix(s) => s.read(buf),
            };
            match res {
                Ok(0) => {
                    return Err(PresignError::ExternalSigner(
                        "TPM2 socket EOF before complete frame arrived".to_owned(),
                    ))
                }
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    return Err(PresignError::ExternalSigner(
                        "TPM2 socket read timed out".to_owned(),
                    ))
                }
                Err(e) => return Err(PresignError::Io(e)),
            }
        }
        Ok(())
    }
}

pub fn validate_tpm2_socket_timeout_ms(timeout_ms: u64) -> Result<Duration, PresignError> {
    if !(MIN_TPM2_SOCKET_TIMEOUT_MS..=MAX_TPM2_SOCKET_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(PresignError::InvalidField(format!(
            "TPM2 socket timeout_ms must be {MIN_TPM2_SOCKET_TIMEOUT_MS}..={MAX_TPM2_SOCKET_TIMEOUT_MS}, got {timeout_ms}"
        )));
    }
    Ok(Duration::from_millis(timeout_ms))
}

/// Isolated socket transport for `swtpm` / TPM2 simulator (`EvidenceTier::Tier2IsolatedEmulator`)
/// over local `TcpStream` or `UnixStream` with strict deadlines and `<= 4096 B` frame cap.
pub struct SocketTpm2Transport {
    stream: TpmSocketStream,
    timeout: Duration,
}

impl SocketTpm2Transport {
    pub fn connect_tcp(addr: SocketAddr, timeout_ms: u64) -> Result<Self, PresignError> {
        if !addr.ip().is_loopback() {
            return Err(PresignError::UnsafeTarget(format!(
                "TPM2 TCP transport refuses non-loopback address {}",
                addr.ip()
            )));
        }
        let timeout = validate_tpm2_socket_timeout_ms(timeout_ms)?;
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_nodelay(true)?;
        let wrapped = TpmSocketStream::Tcp(stream);
        wrapped.set_timeouts(timeout)?;
        Ok(Self {
            stream: wrapped,
            timeout,
        })
    }

    #[cfg(unix)]
    pub fn connect_unix(path: &Path, timeout_ms: u64) -> Result<Self, PresignError> {
        use std::os::unix::fs::FileTypeExt;
        let timeout = validate_tpm2_socket_timeout_ms(timeout_ms)?;
        crate::rotation::reject_symlink_ancestors_and_parent_traversal(path)?;
        let meta = fs::symlink_metadata(path).map_err(|e| {
            PresignError::UnsafeTarget(format!(
                "cannot inspect TPM2 Unix socket {}: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(PresignError::UnsafeTarget(format!(
                "TPM2 Unix socket must be a non-symlink socket: {}",
                path.display()
            )));
        }
        let stream = UnixStream::connect(path)?;
        let wrapped = TpmSocketStream::Unix(stream);
        wrapped.set_timeouts(timeout)?;
        Ok(Self {
            stream: wrapped,
            timeout,
        })
    }
}

impl Tpm2Transport for SocketTpm2Transport {
    fn evidence_tier(&self) -> EvidenceTier {
        EvidenceTier::Tier2IsolatedEmulator
    }

    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
        let _ = Tpm2Header::parse_exact_frame(command)?;
        let deadline = Instant::now() + self.timeout;
        self.stream.write_all_deadline(command, deadline)?;

        let mut hdr_buf = [0u8; TPM2_HEADER_BYTES];
        self.stream.read_exact_deadline(&mut hdr_buf, deadline)?;
        let hdr = Tpm2Header::parse_prefix(&hdr_buf)?;
        let total_len = hdr.size as usize;

        let mut full = vec![0u8; total_len];
        full[..TPM2_HEADER_BYTES].copy_from_slice(&hdr_buf);
        if total_len > TPM2_HEADER_BYTES {
            self.stream
                .read_exact_deadline(&mut full[TPM2_HEADER_BYTES..], deadline)?;
        }
        Ok(full)
    }
}

fn derive_tpm2_ref_p256_key(seed: &[u8; 32]) -> Result<P256SigningKey, PresignError> {
    for ctr in 0u8..=255 {
        let mut hasher = Sha256::new();
        hasher.update(b"VEIL_SW_TPM2_REF_AK_P256_V1\0");
        hasher.update(seed);
        hasher.update([ctr]);
        let digest: [u8; 32] = hasher.finalize().into();
        if let Ok(sk) = P256SigningKey::from_bytes(&digest.into()) {
            return Ok(sk);
        }
    }
    Err(PresignError::InvalidKey(
        "failed to derive deterministic P-256 TPM2 reference key".to_owned(),
    ))
}

struct TransientAkEntry {
    signing_key: P256SigningKey,
    object_attributes: u32,
    qualified_name: Vec<u8>,
}

/// Deterministic pure-Rust TPM 2.0 protocol reference device (`EvidenceTier::Tier3SoftwareReference`).
/// Processes authentic TCG TPM 2.0 wire frames (`GetCapability`, `PCR_Read`, `ReadPublic`,
/// `CreatePrimary`, `Quote`, `FlushContext`) and produces authentic `TPMS_ATTEST` + P-256 low-S ECDSA quotes.
pub struct SoftwareTpm2ReferenceDevice {
    ak_handle: u32,
    ak_signing_key: P256SigningKey,
    transient_seed: [u8; 32],
    next_transient_handle: u32,
    transient_handles: BTreeMap<u32, TransientAkEntry>,
    pcrs: [[u8; 32]; TPM2_PCR_COUNT],
    pcr_update_counter: u32,
    clock_ms: u64,
    reset_count: u32,
    restart_count: u32,
    firmware_version: u64,
}

impl SoftwareTpm2ReferenceDevice {
    pub fn from_deterministic_seed(
        seed: [u8; 32],
        ak_handle: u32,
        pcrs: [[u8; 32]; TPM2_PCR_COUNT],
    ) -> Result<Self, PresignError> {
        validate_persistent_handle(ak_handle)?;
        let ak_signing_key = derive_tpm2_ref_p256_key(&seed)?;
        let mut t_hasher = Sha256::new();
        t_hasher.update(b"VEIL_SW_TPM2_TRANSIENT_SEED_V1\0");
        t_hasher.update(seed);
        let transient_seed: [u8; 32] = t_hasher.finalize().into();
        Ok(Self {
            ak_handle,
            ak_signing_key,
            transient_seed,
            next_transient_handle: TPM_HT_TRANSIENT_MIN + 1,
            transient_handles: BTreeMap::new(),
            pcrs,
            pcr_update_counter: 1,
            clock_ms: 1_800_000_000_000,
            reset_count: 1,
            restart_count: 0,
            firmware_version: 0x0002_0000_003F_0001,
        })
    }

    pub fn active_transient_handle_count(&self) -> usize {
        self.transient_handles.len()
    }

    pub fn persistent_ak_handle(&self) -> u32 {
        self.ak_handle
    }

    pub fn ak_public_key_sec1(&self) -> [u8; 65] {
        let sec1 = self.ak_signing_key.verifying_key().to_sec1_point(false);
        sec1.as_bytes()
            .try_into()
            .expect("uncompressed P-256 SEC1 point is 65 bytes")
    }

    pub fn qualified_signer_name(&self) -> Vec<u8> {
        let tpmt = serialize_p256_tpmt_public(
            &self.ak_public_key_sec1(),
            DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES,
        );
        let obj_name = compute_tpm2_object_name(&tpmt);
        let mut hasher = Sha256::new();
        hasher.update(b"TPM_RH_OWNER_QN\0");
        hasher.update(&obj_name);
        let qn_digest: [u8; 32] = hasher.finalize().into();
        let mut qn = Vec::with_capacity(34);
        qn.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        qn.extend_from_slice(&qn_digest);
        qn
    }

    pub fn set_pcr(&mut self, index: u8, digest: [u8; 32]) -> Result<(), PresignError> {
        if usize::from(index) >= TPM2_PCR_COUNT {
            return Err(PresignError::InvalidField(format!(
                "PCR index {index} out of range 0..=23"
            )));
        }
        self.pcrs[usize::from(index)] = digest;
        self.pcr_update_counter = self.pcr_update_counter.saturating_add(1);
        Ok(())
    }

    pub fn pcr_digest(&self, selection: &PcrSelectionSha256) -> [u8; 32] {
        compute_pcr_composite_sha256(&self.pcrs, selection)
    }

    pub fn public_key_file(
        &self,
        key_id: impl Into<String>,
        device_id: impl Into<String>,
        selection: Option<&PcrSelectionSha256>,
    ) -> Tpm2PublicKeyFileV1 {
        Tpm2PublicKeyFileV1 {
            schema: TPM2_PUBLIC_KEY_SCHEMA_V1.to_owned(),
            key_id: key_id.into(),
            device_id: device_id.into(),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
            ak_public_key_sec1_hex: encode_hex(&self.ak_public_key_sec1()),
            persistent_handle: Some(self.ak_handle),
            expected_pcr_digest_sha256: selection.map(|s| encode_hex(&self.pcr_digest(s))),
        }
    }

    pub fn pinned_ak_key(
        &self,
        key_id: impl Into<String>,
        device_id: impl Into<String>,
        selection: Option<&PcrSelectionSha256>,
    ) -> PinnedTpm2AkKey {
        PinnedTpm2AkKey {
            key_id: key_id.into(),
            device_id: device_id.into(),
            ak_public_key_sec1: self.ak_public_key_sec1(),
            expected_pcr_digest_sha256: selection.map(|s| self.pcr_digest(s)),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        }
    }

    fn build_error_response(rc: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(TPM2_HEADER_BYTES);
        out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        out.extend_from_slice(&(TPM2_HEADER_BYTES as u32).to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());
        out
    }

    fn handle_get_capability(&self, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        let mut cur = Tpm2Cursor::new(payload);
        let capability = cur.read_u32()?;
        let property = cur.read_u32()?;
        let property_count = cur.read_u32()?;
        cur.finish_empty("TPM2_GetCapability command")?;
        if property_count == 0 || property_count > MAX_CAPABILITY_PROPERTIES {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }

        let mut body = Vec::with_capacity(64);
        match capability {
            TPM_CAP_HANDLES => {
                if !(TPM_HT_TRANSIENT_MIN..=TPM_HT_TRANSIENT_MAX).contains(&property) {
                    return Ok(Self::build_error_response(TPM_RC_VALUE));
                }
                let matching: Vec<u32> = self
                    .transient_handles
                    .keys()
                    .copied()
                    .filter(|&h| h >= property)
                    .collect();
                let take_len = matching.len().min(property_count as usize);
                let more_data = u8::from(matching.len() > take_len);
                body.push(more_data);
                body.extend_from_slice(&capability.to_be_bytes());
                body.extend_from_slice(&(take_len as u32).to_be_bytes());
                for h in &matching[..take_len] {
                    body.extend_from_slice(&h.to_be_bytes());
                }
            }
            TPM_CAP_TPM_PROPERTIES => {
                body.push(0u8); // moreData = NO
                body.extend_from_slice(&capability.to_be_bytes());
                let fw_hi = (self.firmware_version >> 32) as u32;
                let fw_lo = (self.firmware_version & 0xFFFF_FFFF) as u32;
                let all_props = [
                    (TPM_PT_FAMILY_INDICATOR, 0x322E_3000u32), // "2.0\0"
                    (TPM_PT_MANUFACTURER, 0x5645_494Cu32),     // "VEIL"
                    (TPM_PT_FIRMWARE_VERSION_1, fw_hi),
                    (TPM_PT_FIRMWARE_VERSION_2, fw_lo),
                ];
                let selected: Vec<(u32, u32)> = all_props
                    .iter()
                    .copied()
                    .filter(|(p, _)| *p >= property)
                    .take(property_count as usize)
                    .collect();
                body.extend_from_slice(&(selected.len() as u32).to_be_bytes());
                for (p, v) in selected {
                    body.extend_from_slice(&p.to_be_bytes());
                    body.extend_from_slice(&v.to_be_bytes());
                }
            }
            TPM_CAP_PCRS => {
                body.push(0u8); // moreData = NO
                body.extend_from_slice(&capability.to_be_bytes());
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                body.push(3u8);
                body.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
            }
            _ => return Ok(Self::build_error_response(TPM_RC_VALUE)),
        }
        finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
    }

    fn handle_pcr_read(&self, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        let mut cur = Tpm2Cursor::new(payload);
        let selection = match PcrSelectionSha256::parse_tpml(&mut cur) {
            Ok(s) => s,
            Err(_) => return Ok(Self::build_error_response(TPM_RC_VALUE)),
        };
        cur.finish_empty("TPM2_PCR_Read command")?;

        let indices = selection.selected_indices();
        // Standard TPM2_PCR_Read returns at most 8 digests per call if larger, or all 24 when <= 4096 B (24*34 = 816 B fits easily!).
        let mut body = Vec::with_capacity(32 + indices.len() * 34);
        body.extend_from_slice(&self.pcr_update_counter.to_be_bytes());
        selection.write_tpml(&mut body);
        body.extend_from_slice(&(indices.len() as u32).to_be_bytes());
        for idx in indices {
            push_tpm2b(
                &mut body,
                &self.pcrs[usize::from(idx)],
                TPM2_SHA256_DIGEST_BYTES,
                "pcrDigest",
            )?;
        }
        finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
    }

    fn handle_read_public(&self, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        let mut cur = Tpm2Cursor::new(payload);
        let handle = cur.read_u32()?;
        cur.finish_empty("TPM2_ReadPublic command")?;
        let (sec1, attrs, qn) = if handle == self.ak_handle {
            (
                self.ak_public_key_sec1(),
                DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES,
                self.qualified_signer_name(),
            )
        } else if let Some(entry) = self.transient_handles.get(&handle) {
            let point = entry.signing_key.verifying_key().to_sec1_point(false);
            let sec1: [u8; 65] = point
                .as_bytes()
                .try_into()
                .expect("uncompressed P-256 SEC1 point is 65 bytes");
            (sec1, entry.object_attributes, entry.qualified_name.clone())
        } else {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        };

        let tpmt = serialize_p256_tpmt_public(&sec1, attrs);
        let name = compute_tpm2_object_name(&tpmt);

        let mut body = Vec::with_capacity(tpmt.len() + name.len() + qn.len() + 6);
        push_tpm2b(&mut body, &tpmt, 512, "outPublic")?;
        push_tpm2b(&mut body, &name, MAX_TPM2B_NAME_BYTES, "name")?;
        push_tpm2b(&mut body, &qn, MAX_TPM2B_NAME_BYTES, "qualifiedName")?;
        finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
    }

    fn handle_create_primary(&mut self, tag: u16, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        if tag != TPM_ST_SESSIONS {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }
        let mut cur = Tpm2Cursor::new(payload);
        let primary_handle = cur.read_u32()?;
        if validate_transient_primary_hierarchy(primary_handle).is_err() {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }

        let auth_size = usize::try_from(cur.read_u32()?).map_err(|_| {
            PresignError::AttestationPolicyViolation(
                "TPM2_CreatePrimary authSize overflow".to_owned(),
            )
        })?;
        let auth_bytes = cur.read_bytes(auth_size)?;
        let mut acur = Tpm2Cursor::new(auth_bytes);
        let session_handle = acur.read_u32()?;
        if session_handle != TPM_RS_PW {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }
        let _nonce_caller = acur.read_tpm2b(64, "nonceCaller")?;
        let _session_attrs = acur.read_u8()?;
        let _hmac = acur.read_tpm2b(64, "hmac")?;
        acur.finish_empty("TPM2_CreatePrimary auth area")?;

        // inSensitive (TPM2B_SENSITIVE_CREATE)
        let in_sensitive = cur.read_tpm2b(128, "inSensitive")?;
        let mut scur = Tpm2Cursor::new(in_sensitive);
        let _user_auth = scur.read_tpm2b(64, "userAuth")?;
        let _sens_data = scur.read_tpm2b(64, "data")?;
        scur.finish_empty("TPMS_SENSITIVE_CREATE")?;

        // inPublic (TPM2B_PUBLIC)
        let in_public = cur.read_tpm2b(512, "inPublic")?;
        let mut pcur = Tpm2Cursor::new(in_public);
        let alg_type = pcur.read_u16()?;
        let name_alg = pcur.read_u16()?;
        let object_attributes = pcur.read_u32()?;
        let _auth_policy = pcur.read_tpm2b(64, "authPolicy")?;
        let symmetric = pcur.read_u16()?;
        let scheme = pcur.read_u16()?;
        let scheme_hash = pcur.read_u16()?;
        let curve_id = pcur.read_u16()?;
        let kdf = pcur.read_u16()?;
        let _unique_x = pcur.read_tpm2b(32, "unique.x")?;
        let _unique_y = pcur.read_tpm2b(32, "unique.y")?;
        pcur.finish_empty("inPublic TPMT_PUBLIC")?;

        if alg_type != TPM_ALG_ECC
            || name_alg != TPM_ALG_SHA256
            || (object_attributes & MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES)
                != MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES
            || (object_attributes & TPMA_OBJECT_DECRYPT) != 0
            || symmetric != TPM_ALG_NULL
            || scheme != TPM_ALG_ECDSA
            || scheme_hash != TPM_ALG_SHA256
            || curve_id != TPM_ECC_NIST_P256
            || kdf != TPM_ALG_NULL
        {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }

        // outsideInfo (TPM2B_DATA) and creationPCR (TPML_PCR_SELECTION)
        let outside_info = cur.read_tpm2b(64, "outsideInfo")?;
        let creation_pcr_count = cur.read_u32()?;
        if creation_pcr_count != 0 {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }
        cur.finish_empty("TPM2_CreatePrimary command")?;

        let handle = self.next_transient_handle;
        if validate_transient_handle(handle).is_err() {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }
        self.next_transient_handle = self.next_transient_handle.saturating_add(1);

        let mut key_seed_hasher = Sha256::new();
        key_seed_hasher.update(self.transient_seed);
        key_seed_hasher.update(primary_handle.to_be_bytes());
        key_seed_hasher.update(handle.to_be_bytes());
        let derived_seed: [u8; 32] = key_seed_hasher.finalize().into();
        let signing_key = derive_tpm2_ref_p256_key(&derived_seed)?;
        let point = signing_key.verifying_key().to_sec1_point(false);
        let sec1: [u8; 65] = point
            .as_bytes()
            .try_into()
            .expect("uncompressed P-256 SEC1 point is 65 bytes");

        let tpmt_public = serialize_p256_tpmt_public(&sec1, object_attributes);
        let name = compute_tpm2_object_name(&tpmt_public);
        let mut qn_hasher = Sha256::new();
        qn_hasher.update(primary_handle.to_be_bytes());
        qn_hasher.update(&name);
        let qn_digest: [u8; 32] = qn_hasher.finalize().into();
        let mut qualified_name = Vec::with_capacity(34);
        qualified_name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        qualified_name.extend_from_slice(&qn_digest);

        self.transient_handles.insert(
            handle,
            TransientAkEntry {
                signing_key,
                object_attributes,
                qualified_name,
            },
        );

        // Minimal spec-compliant TPMS_CREATION_DATA
        let mut creation_data = Vec::with_capacity(64);
        creation_data.extend_from_slice(&0u32.to_be_bytes()); // pcrSelect (empty TPML)
        push_tpm2b(&mut creation_data, &[0u8; 32], 32, "pcrDigest")?;
        creation_data.push(0x01); // locality 0
        creation_data.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // parentNameAlg
        creation_data.extend_from_slice(&4u16.to_be_bytes());
        creation_data.extend_from_slice(&primary_handle.to_be_bytes()); // parentName
        creation_data.extend_from_slice(&4u16.to_be_bytes());
        creation_data.extend_from_slice(&primary_handle.to_be_bytes()); // parentQualifiedName
        push_tpm2b(&mut creation_data, outside_info, 64, "outsideInfo")?;
        let creation_hash = sha256_bytes(&creation_data);

        let ticket_digest: Vec<u8> = if primary_handle == TPM_RH_NULL {
            Vec::new()
        } else {
            let mut th = Sha256::new();
            th.update(b"TPM_ST_CREATION\0");
            th.update(primary_handle.to_be_bytes());
            th.update(&name);
            th.update(creation_hash);
            th.finalize().to_vec()
        };

        let mut params = Vec::with_capacity(256);
        push_tpm2b(&mut params, &tpmt_public, 512, "outPublic")?;
        push_tpm2b(&mut params, &creation_data, 2048, "creationData")?;
        push_tpm2b(&mut params, &creation_hash, 64, "creationHash")?;
        // TPMT_TK_CREATION
        params.extend_from_slice(&TPM_ST_CREATION.to_be_bytes());
        params.extend_from_slice(&primary_handle.to_be_bytes());
        push_tpm2b(&mut params, &ticket_digest, 64, "creationTicket.digest")?;
        // name
        push_tpm2b(&mut params, &name, MAX_TPM2B_NAME_BYTES, "name")?;

        let param_size = u32::try_from(params.len()).map_err(|_| {
            PresignError::InvalidField(
                "TPM2_CreatePrimary response parameterSize overflow".to_owned(),
            )
        })?;
        let mut body = Vec::with_capacity(4 + 4 + params.len() + 5);
        body.extend_from_slice(&handle.to_be_bytes());
        body.extend_from_slice(&param_size.to_be_bytes());
        body.extend_from_slice(&params);
        // Response auth session trailer (nonceTPM=0, attrs=0x01, hmac=0)
        body.extend_from_slice(&0u16.to_be_bytes());
        body.push(0x01);
        body.extend_from_slice(&0u16.to_be_bytes());

        finalize_tpm2_frame(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body)
    }

    fn handle_flush_context(&mut self, tag: u16, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        if tag != TPM_ST_NO_SESSIONS {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }
        let mut cur = Tpm2Cursor::new(payload);
        let flush_handle = cur.read_u32()?;
        cur.finish_empty("TPM2_FlushContext command")?;
        if validate_transient_handle(flush_handle).is_err() {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }
        if self.transient_handles.remove(&flush_handle).is_none() {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }
        finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &[])
    }

    fn handle_quote(&mut self, tag: u16, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        if tag != TPM_ST_SESSIONS {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }
        let mut cur = Tpm2Cursor::new(payload);
        let sign_handle = cur.read_u32()?;
        let is_persistent_ak = sign_handle == self.ak_handle;
        let has_transient_ak = self.transient_handles.contains_key(&sign_handle);
        if validate_sign_handle(sign_handle).is_err() || (!is_persistent_ak && !has_transient_ak) {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }

        let auth_size = usize::try_from(cur.read_u32()?).map_err(|_| {
            PresignError::AttestationPolicyViolation("TPM2_Quote authSize overflow".to_owned())
        })?;
        let auth_bytes = cur.read_bytes(auth_size)?;
        let mut acur = Tpm2Cursor::new(auth_bytes);
        let session_handle = acur.read_u32()?;
        if session_handle != TPM_RS_PW {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }
        let _nonce_caller = acur.read_tpm2b(64, "nonceCaller")?;
        let _session_attrs = acur.read_u8()?;
        let _hmac = acur.read_tpm2b(64, "hmac")?;
        acur.finish_empty("TPM2_Quote auth area")?;

        let extra_data = cur
            .read_tpm2b(MAX_TPM2B_EXTRA_DATA_BYTES, "qualifyingData")?
            .to_vec();
        let scheme = cur.read_u16()?;
        match scheme {
            TPM_ALG_ECDSA => {
                let hash_alg = cur.read_u16()?;
                if hash_alg != TPM_ALG_SHA256 {
                    return Ok(Self::build_error_response(TPM_RC_VALUE));
                }
            }
            TPM_ALG_NULL => {}
            _ => return Ok(Self::build_error_response(TPM_RC_VALUE)),
        }
        let selection = match PcrSelectionSha256::parse_tpml(&mut cur) {
            Ok(s) => s,
            Err(_) => return Ok(Self::build_error_response(TPM_RC_VALUE)),
        };
        cur.finish_empty("TPM2_Quote command")?;

        self.clock_ms = self.clock_ms.saturating_add(1);
        let pcr_digest = self.pcr_digest(&selection);
        let qualified_signer = if is_persistent_ak {
            self.qualified_signer_name()
        } else {
            self.transient_handles
                .get(&sign_handle)
                .expect("verified transient handle exists")
                .qualified_name
                .clone()
        };
        let attest = TpmsAttestQuote {
            qualified_signer,
            extra_data,
            clock_info: TpmsClockInfo {
                clock: self.clock_ms,
                reset_count: self.reset_count,
                restart_count: self.restart_count,
                safe: true,
            },
            firmware_version: self.firmware_version,
            quote_info: TpmsQuoteInfo {
                pcr_select: selection,
                pcr_digest,
            },
        };
        let attest_bytes = attest.to_bytes()?;
        let signing_key = if is_persistent_ak {
            &self.ak_signing_key
        } else {
            &self
                .transient_handles
                .get(&sign_handle)
                .expect("verified transient handle exists")
                .signing_key
        };
        let raw_sig: P256Signature = signing_key.sign(&attest_bytes);
        let low_s_sig = raw_sig.normalize_s();
        let sig_bytes = low_s_sig.to_bytes();

        let mut params = Vec::with_capacity(attest_bytes.len() + 76);
        push_tpm2b(&mut params, &attest_bytes, 1024, "quoted")?;
        params.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
        params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        push_tpm2b(&mut params, &sig_bytes[0..32], 32, "signatureR")?;
        push_tpm2b(&mut params, &sig_bytes[32..64], 32, "signatureS")?;

        let param_size = u32::try_from(params.len()).map_err(|_| {
            PresignError::InvalidField("TPM2_Quote response parameterSize overflow".to_owned())
        })?;
        let mut body = Vec::with_capacity(4 + params.len() + 5);
        body.extend_from_slice(&param_size.to_be_bytes());
        body.extend_from_slice(&params);
        // Response auth session trailer (nonceTPM=0, attrs=0x01, hmac=0)
        body.extend_from_slice(&0u16.to_be_bytes());
        body.push(0x01);
        body.extend_from_slice(&0u16.to_be_bytes());

        finalize_tpm2_frame(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body)
    }
}

impl Tpm2Transport for SoftwareTpm2ReferenceDevice {
    fn evidence_tier(&self) -> EvidenceTier {
        EvidenceTier::Tier3SoftwareReference
    }

    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
        let hdr = Tpm2Header::parse_exact_frame(command)?;
        let payload = &command[TPM2_HEADER_BYTES..];
        match hdr.code {
            TPM2_CC_GET_CAPABILITY => {
                if hdr.tag != TPM_ST_NO_SESSIONS {
                    return Ok(Self::build_error_response(TPM_RC_VALUE));
                }
                self.handle_get_capability(payload)
            }
            TPM2_CC_PCR_READ => {
                if hdr.tag != TPM_ST_NO_SESSIONS {
                    return Ok(Self::build_error_response(TPM_RC_VALUE));
                }
                self.handle_pcr_read(payload)
            }
            TPM2_CC_READ_PUBLIC => {
                if hdr.tag != TPM_ST_NO_SESSIONS {
                    return Ok(Self::build_error_response(TPM_RC_VALUE));
                }
                self.handle_read_public(payload)
            }
            TPM2_CC_CREATE_PRIMARY => self.handle_create_primary(hdr.tag, payload),
            TPM2_CC_FLUSH_CONTEXT => self.handle_flush_context(hdr.tag, payload),
            TPM2_CC_QUOTE => self.handle_quote(hdr.tag, payload),
            _ => Ok(Self::build_error_response(TPM_RC_COMMAND_CODE)),
        }
    }
}

// ============================================================================
// PCR Baseline Management & Signed Planned-Update Transition (Lv 83)
// ============================================================================

/// Pure Kani-verifiable SHA-256 PCR selection mask validator.
///
/// Returns the number of selected PCRs (`1..=24`) and rejects the empty mask `[0, 0, 0]`.
pub fn validate_pcr_selection_mask(mask: [u8; 3]) -> Result<u8, &'static str> {
    if mask == [0, 0, 0] {
        return Err("TPM2 SHA-256 PCR selection mask must not be empty");
    }
    let count = (mask[0].count_ones() + mask[1].count_ones() + mask[2].count_ones()) as u8;
    Ok(count)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PcrBaselineVerdict {
    Matched,
    PlannedTransitionApproved,
    RejectedUnsafeTpmState,
    RejectedTierDowngrade,
    RejectedMaskMismatch,
    RejectedClockRollback,
    RejectedHostMismatch,
    RejectedUnsignedDrift,
    RejectedInvalidTransition,
}

impl PcrBaselineVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::PlannedTransitionApproved => "planned_transition_approved",
            Self::RejectedUnsafeTpmState => "rejected_unsafe_tpm_state",
            Self::RejectedTierDowngrade => "rejected_tier_downgrade",
            Self::RejectedMaskMismatch => "rejected_mask_mismatch",
            Self::RejectedClockRollback => "rejected_clock_rollback",
            Self::RejectedHostMismatch => "rejected_host_mismatch",
            Self::RejectedUnsignedDrift => "rejected_unsigned_drift",
            Self::RejectedInvalidTransition => "rejected_invalid_transition",
        }
    }

    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Matched | Self::PlannedTransitionApproved)
    }
}

impl fmt::Display for PcrBaselineVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrPlannedTransitionCheck<'a> {
    pub from_digest: &'a [u8; 32],
    pub to_digest: &'a [u8; 32],
    pub update_mask: [u8; 3],
    pub update_tier_rank: u8,
    pub target_epoch: u64,
    pub expires_at_unix: u64,
    pub signature_valid: bool,
}

/// Pure Kani-verifiable fail-closed decision function for TPM 2.0 PCR baseline checks
/// and authority-signed planned PCR update transitions.
///
/// Enforces:
/// - NV-safe transient TPM state (`!nv_written && transient_flushed && residual_handles == 0`)
/// - Strict evidence-tier monotonicity (`1 <= live_tier_rank <= baseline_tier_rank <= 3`)
/// - Non-empty matching PCR selection mask
/// - Wall-clock monotonicity (`now_unix >= baseline_updated_at_unix`)
/// - Host binding agreement (`host_binding_matches`)
/// - No silent bypass of `planned_update` when `baseline_digest == live_digest`
/// - Rejects no-op (`from_digest == to_digest`), invalid/tampered/expired, or downgraded updates
#[allow(clippy::too_many_arguments)]
pub fn check_pcr_baseline_or_signed_transition(
    baseline_mask: [u8; 3],
    live_mask: [u8; 3],
    baseline_digest: &[u8; 32],
    live_digest: &[u8; 32],
    baseline_epoch: u64,
    baseline_tier_rank: u8,
    live_tier_rank: u8,
    host_binding_matches: bool,
    baseline_updated_at_unix: u64,
    now_unix: u64,
    nv_written: bool,
    transient_flushed: bool,
    residual_handles: u32,
    planned_update: Option<PcrPlannedTransitionCheck<'_>>,
) -> PcrBaselineVerdict {
    if nv_written || !transient_flushed || residual_handles != 0 {
        return PcrBaselineVerdict::RejectedUnsafeTpmState;
    }
    if !(1..=3).contains(&baseline_tier_rank)
        || !(1..=3).contains(&live_tier_rank)
        || live_tier_rank > baseline_tier_rank
    {
        return PcrBaselineVerdict::RejectedTierDowngrade;
    }
    if live_mask != baseline_mask || live_mask == [0, 0, 0] {
        return PcrBaselineVerdict::RejectedMaskMismatch;
    }
    if now_unix < baseline_updated_at_unix {
        return PcrBaselineVerdict::RejectedClockRollback;
    }
    if !host_binding_matches {
        return PcrBaselineVerdict::RejectedHostMismatch;
    }
    match planned_update {
        None => {
            if baseline_epoch == 0 {
                return PcrBaselineVerdict::RejectedInvalidTransition;
            }
            if ct_eq_32(baseline_digest, live_digest) {
                PcrBaselineVerdict::Matched
            } else {
                PcrBaselineVerdict::RejectedUnsignedDrift
            }
        }
        Some(u) => {
            if !(1..=3).contains(&u.update_tier_rank) || u.update_tier_rank > baseline_tier_rank {
                return PcrBaselineVerdict::RejectedTierDowngrade;
            }
            if u.signature_valid
                && baseline_epoch > 0
                && u.update_tier_rank == live_tier_rank
                && u.update_tier_rank <= baseline_tier_rank
                && u.update_mask == baseline_mask
                && !ct_eq_32(u.from_digest, u.to_digest)
                && ct_eq_32(u.from_digest, baseline_digest)
                && ct_eq_32(u.to_digest, live_digest)
                && u.target_epoch > baseline_epoch
                && now_unix < u.expires_at_unix
            {
                PcrBaselineVerdict::PlannedTransitionApproved
            } else {
                PcrBaselineVerdict::RejectedInvalidTransition
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tpm2PcrBaselineV1 {
    pub schema: String,
    pub evidence_tier: EvidenceTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub pcr_indices: Vec<u8>,
    pub pcr_mask_hex: String,
    pub pcr_values_sha256: Vec<String>,
    pub expected_pcr_digest_sha256: String,
    pub baseline_epoch: u64,
    pub updated_at_unix: u64,
}

impl Tpm2PcrBaselineV1 {
    pub fn from_transient_quote(
        quote: &Tpm2TransientQuoteResult,
        baseline_epoch: u64,
        updated_at_unix: u64,
    ) -> Result<Self, PresignError> {
        Self::from_transient_quote_with_host(quote, baseline_epoch, updated_at_unix, None)
    }

    pub fn from_transient_quote_with_host(
        quote: &Tpm2TransientQuoteResult,
        baseline_epoch: u64,
        updated_at_unix: u64,
        host_id: Option<String>,
    ) -> Result<Self, PresignError> {
        if quote.nv_written || !quote.transient_handle_flushed || quote.residual_handles != 0 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "refusing to create PCR baseline from unsafe TPM2 quote state (nv_written={}, flushed={}, residual_handles={})",
                quote.nv_written, quote.transient_handle_flushed, quote.residual_handles
            )));
        }
        if let Some(ref h) = host_id {
            validate_key_id(h)?;
        }
        let selection = PcrSelectionSha256::from_pcr_indices(&quote.pcr_indices)?;
        let baseline = Self {
            schema: TPM2_PCR_BASELINE_SCHEMA_V1.to_owned(),
            evidence_tier: quote.evidence_tier,
            host_id,
            pcr_indices: selection.selected_indices(),
            pcr_mask_hex: encode_hex(&selection.mask()),
            pcr_values_sha256: quote.pcr_values_sha256.clone(),
            expected_pcr_digest_sha256: quote.expected_pcr_digest_sha256.clone(),
            baseline_epoch,
            updated_at_unix,
        };
        let _ = validate_tpm2_pcr_baseline(&baseline)?;
        Ok(baseline)
    }
}

pub fn validate_tpm2_pcr_baseline(
    baseline: &Tpm2PcrBaselineV1,
) -> Result<(PcrSelectionSha256, [u8; 32]), PresignError> {
    if baseline.schema != TPM2_PCR_BASELINE_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported TPM2 PCR baseline schema: expected {TPM2_PCR_BASELINE_SCHEMA_V1}, got {}",
            baseline.schema
        )));
    }
    if baseline.baseline_epoch == 0 {
        return Err(PresignError::InvalidField(
            "TPM2 PCR baseline baseline_epoch must be >= 1".to_owned(),
        ));
    }
    if let Some(ref host_id) = baseline.host_id {
        validate_key_id(host_id)?;
    }
    let mask = decode_hex_fixed::<3>(&baseline.pcr_mask_hex, "pcr_mask_hex")?;
    let selection = PcrSelectionSha256::from_mask(mask)?;
    let expected_indices = selection.selected_indices();
    if baseline.pcr_indices != expected_indices {
        return Err(PresignError::InvalidField(format!(
            "TPM2 PCR baseline pcr_indices {:?} do not match pcr_mask_hex {}",
            baseline.pcr_indices, baseline.pcr_mask_hex
        )));
    }
    if baseline.pcr_values_sha256.len() != expected_indices.len() {
        return Err(PresignError::InvalidField(format!(
            "TPM2 PCR baseline pcr_values_sha256 count {} does not match selected PCR count {}",
            baseline.pcr_values_sha256.len(),
            expected_indices.len()
        )));
    }
    let mut composite = Sha256::new();
    for val_hex in &baseline.pcr_values_sha256 {
        let pcr_bytes = decode_hex_fixed::<32>(val_hex, "pcr_values_sha256")?;
        composite.update(pcr_bytes);
    }
    let recomputed: [u8; 32] = composite.finalize().into();
    let expected_digest = decode_hex_fixed::<32>(
        &baseline.expected_pcr_digest_sha256,
        "expected_pcr_digest_sha256",
    )?;
    if !ct_eq_32(&recomputed, &expected_digest) {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2 PCR baseline expected_pcr_digest_sha256 does not match composite SHA-256 of pcr_values_sha256".to_owned(),
        ));
    }
    Ok((selection, expected_digest))
}

/// Cryptographically and structurally validate a `Tpm2TransientQuoteResult` against an
/// existing `Tpm2PcrBaselineV1` before trusting its PCR digest as a planned-update target:
/// 1. NV-safe transient state (`!nv_written && transient_handle_flushed && residual_handles == 0`)
/// 2. No evidence-tier downgrade (`tq.evidence_tier <= baseline.evidence_tier`) and identical `pcr_indices`
/// 3. `compute_pcr_composite_sha256` over `tq.pcr_values_sha256` equals `tq.expected_pcr_digest_sha256`
/// 4. `verify_tpm2_quote_attestation_struct(&tq.attestation, &pinned_ak, ...)` succeeds cryptographically
pub fn verify_transient_quote_result_for_baseline(
    tq: &Tpm2TransientQuoteResult,
    baseline: &Tpm2PcrBaselineV1,
) -> Result<[u8; 32], PresignError> {
    if tq.nv_written || !tq.transient_handle_flushed || tq.residual_handles != 0 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "refusing unsafe TPM2 transient quote (nv_written={}, flushed={}, residual_handles={})",
            tq.nv_written, tq.transient_handle_flushed, tq.residual_handles
        )));
    }
    let (baseline_sel, _) = validate_tpm2_pcr_baseline(baseline)?;
    if tq.evidence_tier > baseline.evidence_tier {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "transient quote evidence_tier downgrade rejected: quote={} (rank {}) > baseline={} (rank {})",
            tq.evidence_tier,
            tq.evidence_tier.rank(),
            baseline.evidence_tier,
            baseline.evidence_tier.rank()
        )));
    }
    if tq.pcr_indices != baseline.pcr_indices {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "transient quote pcr_indices {:?} do not match baseline pcr_indices {:?}",
            tq.pcr_indices, baseline.pcr_indices
        )));
    }
    let quote_sel = PcrSelectionSha256::from_pcr_indices(&tq.pcr_indices)?;
    if quote_sel.mask() != baseline_sel.mask() {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "transient quote PCR mask 0x{} does not match baseline mask 0x{}",
            encode_hex(&quote_sel.mask()),
            baseline.pcr_mask_hex
        )));
    }
    if tq.pcr_values_sha256.len() != tq.pcr_indices.len() {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "transient quote pcr_values_sha256 count {} does not match pcr_indices count {}",
            tq.pcr_values_sha256.len(),
            tq.pcr_indices.len()
        )));
    }
    let mut pcr_bank = [[0u8; 32]; TPM2_PCR_COUNT];
    for (&idx, val_hex) in tq.pcr_indices.iter().zip(tq.pcr_values_sha256.iter()) {
        pcr_bank[usize::from(idx)] = decode_hex_fixed::<32>(val_hex, "pcr_values_sha256")?;
    }
    let recomputed = compute_pcr_composite_sha256(&pcr_bank, &quote_sel);
    let expected_digest =
        decode_hex_fixed::<32>(&tq.expected_pcr_digest_sha256, "expected_pcr_digest_sha256")?;
    if !ct_eq_32(&recomputed, &expected_digest) {
        return Err(PresignError::AttestationPolicyViolation(
            "transient quote expected_pcr_digest_sha256 does not match compute_pcr_composite_sha256(pcr_values_sha256)".to_owned(),
        ));
    }
    if tq.public_key.provisioned_evidence_tier != tq.evidence_tier {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "transient quote public_key provisioned_evidence_tier ({}) does not match quote evidence_tier ({})",
            tq.public_key.provisioned_evidence_tier, tq.evidence_tier
        )));
    }
    if tq.ak_public_key_sec1_hex != tq.public_key.ak_public_key_sec1_hex {
        return Err(PresignError::AttestationPolicyViolation(
            "transient quote ak_public_key_sec1_hex does not match public_key.ak_public_key_sec1_hex".to_owned(),
        ));
    }
    let pinned_ak = tq.public_key.to_pinned_ak_key()?;
    let extra_data = decode_hex_fixed::<32>(&tq.extra_data_hex, "extra_data_hex")?;
    let _ = verify_tpm2_quote_attestation_struct(
        &tq.attestation,
        &pinned_ak,
        &extra_data,
        &expected_digest,
        quote_sel,
    )?;
    Ok(expected_digest)
}

pub fn save_tpm2_pcr_baseline_file(
    path: &Path,
    baseline: &Tpm2PcrBaselineV1,
) -> Result<(), PresignError> {
    let _ = validate_tpm2_pcr_baseline(baseline)?;
    let mut bytes = serde_json::to_vec_pretty(baseline)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o600)
}

pub fn load_tpm2_pcr_baseline_file(path: &Path) -> Result<Tpm2PcrBaselineV1, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_TPM2_FILE_BYTES)?;
    let parsed: Tpm2PcrBaselineV1 = serde_json::from_str(&raw)?;
    let _ = validate_tpm2_pcr_baseline(&parsed)?;
    Ok(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tpm2PcrPlannedUpdateV1 {
    pub schema: String,
    pub evidence_tier: EvidenceTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub pcr_indices: Vec<u8>,
    pub pcr_mask_hex: String,
    pub from_pcr_digest_sha256: String,
    pub to_pcr_digest_sha256: String,
    pub target_baseline_epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub reason: String,
    pub key_id: String,
    pub signature_hex: String,
}

fn validate_pcr_update_reason(reason: &str) -> Result<(), PresignError> {
    if reason.is_empty() || reason.len() > MAX_PCR_UPDATE_REASON_LEN {
        return Err(PresignError::InvalidField(format!(
            "TPM2 PCR planned update reason length must be 1..={MAX_PCR_UPDATE_REASON_LEN}"
        )));
    }
    if reason.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(PresignError::InvalidField(
            "TPM2 PCR planned update reason must not contain ASCII control characters".to_owned(),
        ));
    }
    Ok(())
}

fn push_u32_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PresignError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| PresignError::InvalidField("canonical field exceeds u32 length".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Deterministic domain-separated canonical signing bytes for `Tpm2PcrPlannedUpdateV1`.
/// Cryptographically binds `evidence_tier`, optional `host_id`, PCR selection, `from`/`to`
/// digests (rejecting no-op transitions), target epoch, temporal window, reason, and signer key ID.
pub fn canonical_tpm2_pcr_planned_update_bytes(
    update: &Tpm2PcrPlannedUpdateV1,
) -> Result<Vec<u8>, PresignError> {
    if update.schema != TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported TPM2 PCR planned update schema: expected {TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1}, got {}",
            update.schema
        )));
    }
    if update.target_baseline_epoch == 0 {
        return Err(PresignError::InvalidField(
            "TPM2 PCR planned update target_baseline_epoch must be >= 1".to_owned(),
        ));
    }
    if update.issued_at_unix == 0 || update.expires_at_unix <= update.issued_at_unix {
        return Err(PresignError::InvalidTemporalWindow {
            issued_at_unix: update.issued_at_unix,
            expires_at_unix: update.expires_at_unix,
        });
    }
    let ttl = update.expires_at_unix - update.issued_at_unix;
    if ttl > MAX_PCR_UPDATE_TTL_SECS {
        return Err(PresignError::InvalidField(format!(
            "TPM2 PCR planned update TTL {ttl}s exceeds maximum {MAX_PCR_UPDATE_TTL_SECS}s"
        )));
    }
    validate_pcr_update_reason(&update.reason)?;
    validate_key_id(&update.key_id)?;
    if let Some(ref host_id) = update.host_id {
        validate_key_id(host_id)?;
    }

    let mask = decode_hex_fixed::<3>(&update.pcr_mask_hex, "pcr_mask_hex")?;
    let selection = PcrSelectionSha256::from_mask(mask)?;
    let expected_indices = selection.selected_indices();
    if update.pcr_indices != expected_indices {
        return Err(PresignError::InvalidField(format!(
            "TPM2 PCR planned update pcr_indices {:?} do not match pcr_mask_hex {}",
            update.pcr_indices, update.pcr_mask_hex
        )));
    }
    let from_digest =
        decode_hex_fixed::<32>(&update.from_pcr_digest_sha256, "from_pcr_digest_sha256")?;
    let to_digest = decode_hex_fixed::<32>(&update.to_pcr_digest_sha256, "to_pcr_digest_sha256")?;
    if ct_eq_32(&from_digest, &to_digest) {
        return Err(PresignError::InvalidField(
            "TPM2 PCR planned update must not be a no-op (from_pcr_digest_sha256 == to_pcr_digest_sha256)".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(320);
    out.extend_from_slice(TPM2_PCR_UPDATE_DOMAIN_V1);
    push_u32_len_prefixed(&mut out, update.schema.as_bytes())?;
    out.push(update.evidence_tier.rank());
    push_u32_len_prefixed(&mut out, update.evidence_tier.as_str().as_bytes())?;
    match update.host_id.as_deref() {
        Some(host_id) => {
            out.push(1u8);
            push_u32_len_prefixed(&mut out, host_id.as_bytes())?;
        }
        None => {
            out.push(0u8);
        }
    }
    out.extend_from_slice(&mask);
    out.push(expected_indices.len() as u8);
    out.extend_from_slice(&expected_indices);
    out.extend_from_slice(&from_digest);
    out.extend_from_slice(&to_digest);
    out.extend_from_slice(&update.target_baseline_epoch.to_be_bytes());
    out.extend_from_slice(&update.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&update.expires_at_unix.to_be_bytes());
    push_u32_len_prefixed(&mut out, update.reason.as_bytes())?;
    push_u32_len_prefixed(&mut out, update.key_id.as_bytes())?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_tpm2_pcr_planned_update(
    selection: PcrSelectionSha256,
    evidence_tier: EvidenceTier,
    host_id: Option<&str>,
    from_pcr_digest: &[u8; 32],
    to_pcr_digest: &[u8; 32],
    target_baseline_epoch: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    reason: &str,
    authority_key_id: &str,
    authority_signing_key: &Ed25519SigningKey,
) -> Result<Tpm2PcrPlannedUpdateV1, PresignError> {
    let _ = PcrSelectionSha256::from_mask(selection.mask())?;
    let mut update = Tpm2PcrPlannedUpdateV1 {
        schema: TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1.to_owned(),
        evidence_tier,
        host_id: host_id.map(str::to_owned),
        pcr_indices: selection.selected_indices(),
        pcr_mask_hex: encode_hex(&selection.mask()),
        from_pcr_digest_sha256: encode_hex(from_pcr_digest),
        to_pcr_digest_sha256: encode_hex(to_pcr_digest),
        target_baseline_epoch,
        issued_at_unix,
        expires_at_unix,
        reason: reason.to_owned(),
        key_id: authority_key_id.to_owned(),
        signature_hex: String::new(),
    };
    let canonical = canonical_tpm2_pcr_planned_update_bytes(&update)?;
    let sig: Ed25519Signature = authority_signing_key.sign(&canonical);
    update.signature_hex = encode_hex(&sig.to_bytes());
    Ok(update)
}

pub fn verify_tpm2_pcr_planned_update(
    update: &Tpm2PcrPlannedUpdateV1,
    authority_keys: &[TrustedKey],
    now_unix: u64,
) -> Result<(PcrSelectionSha256, [u8; 32], [u8; 32]), PresignError> {
    let canonical = canonical_tpm2_pcr_planned_update_bytes(update)?;
    if now_unix < update.issued_at_unix {
        return Err(PresignError::NotYetValid {
            now_unix,
            issued_at_unix: update.issued_at_unix,
        });
    }
    if now_unix >= update.expires_at_unix {
        return Err(PresignError::Expired {
            now_unix,
            expires_at_unix: update.expires_at_unix,
        });
    }
    let authority = authority_keys
        .iter()
        .find(|k| k.key_id == update.key_id)
        .ok_or_else(|| PresignError::UntrustedSigner(update.key_id.clone()))?;
    let sig_bytes = decode_hex_fixed::<64>(&update.signature_hex, "signature_hex")?;
    let sig = Ed25519Signature::from_bytes(&sig_bytes);
    authority
        .verifying_key
        .verify_strict(&canonical, &sig)
        .map_err(|_| PresignError::SignatureInvalid)?;

    let mask = decode_hex_fixed::<3>(&update.pcr_mask_hex, "pcr_mask_hex")?;
    let selection = PcrSelectionSha256::from_mask(mask)?;
    let from_digest =
        decode_hex_fixed::<32>(&update.from_pcr_digest_sha256, "from_pcr_digest_sha256")?;
    let to_digest = decode_hex_fixed::<32>(&update.to_pcr_digest_sha256, "to_pcr_digest_sha256")?;
    Ok((selection, from_digest, to_digest))
}

pub fn save_tpm2_pcr_planned_update_file(
    path: &Path,
    update: &Tpm2PcrPlannedUpdateV1,
) -> Result<(), PresignError> {
    let _ = canonical_tpm2_pcr_planned_update_bytes(update)?;
    let _ = decode_hex_fixed::<64>(&update.signature_hex, "signature_hex")?;
    let mut bytes = serde_json::to_vec_pretty(update)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o600)
}

pub fn load_tpm2_pcr_planned_update_file(
    path: &Path,
) -> Result<Tpm2PcrPlannedUpdateV1, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_TPM2_FILE_BYTES)?;
    Ok(serde_json::from_str(&raw)?)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2PcrCheckReport {
    pub verdict: PcrBaselineVerdict,
    pub matched: bool,
    pub drift_detected: bool,
    pub planned_transition_applied: bool,
    pub nv_written: bool,
    pub residual_handles: u32,
    pub baseline_epoch_before: u64,
    pub baseline_epoch_after: u64,
    pub evidence_tier: EvidenceTier,
    pub pcr_indices: Vec<u8>,
    pub baseline_digest_sha256: String,
    pub live_digest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_baseline: Option<Tpm2PcrBaselineV1>,
}

/// Capture a live NV-safe transient TPM 2.0 Quote on `transport` (`nv_written=false`,
/// `residual_handles=0`), evaluate `check_pcr_baseline_or_signed_transition`, and return
/// a structured `Tpm2PcrCheckReport` (including `updated_baseline` ONLY when
/// `PcrBaselineVerdict::PlannedTransitionApproved`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_tpm2_pcr_check(
    transport: &mut dyn Tpm2Transport,
    hierarchy: Tpm2TransientHierarchy,
    extra_data: &[u8; 32],
    selection: PcrSelectionSha256,
    baseline: &Tpm2PcrBaselineV1,
    planned_update: Option<&Tpm2PcrPlannedUpdateV1>,
    authority_keys: &[TrustedKey],
    expected_host_id: Option<&str>,
    now_unix: u64,
) -> Result<Tpm2PcrCheckReport, PresignError> {
    if let Some(h) = expected_host_id {
        validate_key_id(h)?;
    }
    let (baseline_sel, baseline_digest) = validate_tpm2_pcr_baseline(baseline)?;
    let quote = execute_transient_attestation_quote(transport, hierarchy, extra_data, selection)?;
    let live_digest = decode_hex_fixed::<32>(
        &quote.expected_pcr_digest_sha256,
        "expected_pcr_digest_sha256",
    )?;

    let mut prepared_from = [0u8; 32];
    let mut prepared_to = [0u8; 32];
    let mut prepared_mask = [0u8; 3];
    let mut invalid_detail: Option<String> = None;

    let check_opt = if let Some(u) = planned_update {
        let prepared_sig_valid = match verify_tpm2_pcr_planned_update(u, authority_keys, now_unix) {
            Ok((sel, from_d, to_d)) => {
                prepared_mask = sel.mask();
                prepared_from = from_d;
                prepared_to = to_d;
                true
            }
            Err(err) => {
                invalid_detail = Some(err.to_string());
                false
            }
        };
        Some(PcrPlannedTransitionCheck {
            from_digest: &prepared_from,
            to_digest: &prepared_to,
            update_mask: prepared_mask,
            update_tier_rank: u.evidence_tier.rank(),
            target_epoch: u.target_baseline_epoch,
            expires_at_unix: u.expires_at_unix,
            signature_valid: prepared_sig_valid,
        })
    } else {
        None
    };

    let host_binding_matches = baseline.host_id.as_deref() == expected_host_id
        && match planned_update {
            Some(u) => u.host_id.as_deref() == baseline.host_id.as_deref(),
            None => true,
        };

    let verdict = check_pcr_baseline_or_signed_transition(
        baseline_sel.mask(),
        selection.mask(),
        &baseline_digest,
        &live_digest,
        baseline.baseline_epoch,
        baseline.evidence_tier.rank(),
        quote.evidence_tier.rank(),
        host_binding_matches,
        baseline.updated_at_unix,
        now_unix,
        quote.nv_written,
        quote.transient_handle_flushed,
        quote.residual_handles,
        check_opt,
    );

    let drift_detected = !ct_eq_32(&baseline_digest, &live_digest);
    let (baseline_epoch_after, updated_baseline) = match (verdict, planned_update) {
        (PcrBaselineVerdict::PlannedTransitionApproved, Some(u)) => {
            let next = Tpm2PcrBaselineV1::from_transient_quote_with_host(
                &quote,
                u.target_baseline_epoch,
                now_unix,
                baseline.host_id.clone(),
            )?;
            (u.target_baseline_epoch, Some(next))
        }
        _ => (baseline.baseline_epoch, None),
    };

    let detail = match verdict {
        PcrBaselineVerdict::Matched | PcrBaselineVerdict::PlannedTransitionApproved => None,
        PcrBaselineVerdict::RejectedUnsafeTpmState => Some(format!(
            "unsafe TPM2 transient state: nv_written={}, transient_flushed={}, residual_handles={}",
            quote.nv_written, quote.transient_handle_flushed, quote.residual_handles
        )),
        PcrBaselineVerdict::RejectedTierDowngrade => Some(format!(
            "evidence tier downgrade rejected: baseline={} (rank {}) live={} (rank {})",
            baseline.evidence_tier,
            baseline.evidence_tier.rank(),
            quote.evidence_tier,
            quote.evidence_tier.rank()
        )),
        PcrBaselineVerdict::RejectedMaskMismatch => Some(format!(
            "PCR selection mask mismatch: baseline={} live={}",
            baseline.pcr_mask_hex,
            encode_hex(&selection.mask())
        )),
        PcrBaselineVerdict::RejectedClockRollback => Some(format!(
            "wall-clock rollback rejected: now_unix={now_unix} < baseline.updated_at_unix={}",
            baseline.updated_at_unix
        )),
        PcrBaselineVerdict::RejectedHostMismatch => Some(format!(
            "host_id binding mismatch: baseline={:?} expected={:?} update={:?}",
            baseline.host_id,
            expected_host_id,
            planned_update.and_then(|u| u.host_id.as_deref())
        )),
        PcrBaselineVerdict::RejectedUnsignedDrift => {
            Some("PCR drift detected without a signed planned-update approval".to_owned())
        }
        PcrBaselineVerdict::RejectedInvalidTransition => invalid_detail.or_else(|| {
            Some(
                "planned PCR update rejected (digest, no-op, tier, mask, monotonic epoch, or expiry invariant violated)"
                    .to_owned(),
            )
        }),
    };

    Ok(Tpm2PcrCheckReport {
        verdict,
        matched: verdict == PcrBaselineVerdict::Matched,
        drift_detected,
        planned_transition_applied: verdict == PcrBaselineVerdict::PlannedTransitionApproved,
        nv_written: quote.nv_written,
        residual_handles: quote.residual_handles,
        baseline_epoch_before: baseline.baseline_epoch,
        baseline_epoch_after,
        evidence_tier: quote.evidence_tier,
        pcr_indices: quote.pcr_indices,
        baseline_digest_sha256: baseline.expected_pcr_digest_sha256.clone(),
        live_digest_sha256: quote.expected_pcr_digest_sha256,
        detail,
        updated_baseline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_read_public_frame_with_attrs(sec1: &[u8; 65], attrs: u32) -> Vec<u8> {
        let tpmt = serialize_p256_tpmt_public(sec1, attrs);
        let name = compute_tpm2_object_name(&tpmt);
        let mut qn = Vec::with_capacity(34);
        qn.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        qn.extend_from_slice(&sha256_bytes(&name));
        let mut body = Vec::new();
        push_tpm2b(&mut body, &tpmt, 512, "outPublic").unwrap();
        push_tpm2b(&mut body, &name, MAX_TPM2B_NAME_BYTES, "name").unwrap();
        push_tpm2b(&mut body, &qn, MAX_TPM2B_NAME_BYTES, "qualifiedName").unwrap();
        finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body).unwrap()
    }

    #[test]
    fn parse_read_public_enforces_mandatory_restricted_ak_object_attributes() {
        let dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x19; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            [[0xaa; 32]; TPM2_PCR_COUNT],
        )
        .unwrap();
        let sec1 = dev.ak_public_key_sec1();

        // Valid restricted AK succeeds.
        let ok_frame = build_read_public_frame_with_attrs(&sec1, DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES);
        assert!(parse_tpm2_read_public_response(&ok_frame).is_ok());

        // Clearing any mandatory bit (FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN, RESTRICTED,
        // SIGN_ENCRYPT) fails closed.
        for missing_flag in [
            TPMA_OBJECT_RESTRICTED,
            TPMA_OBJECT_FIXED_TPM,
            TPMA_OBJECT_FIXED_PARENT,
            TPMA_OBJECT_SENSITIVE_DATA_ORIGIN,
            TPMA_OBJECT_SIGN_ENCRYPT,
        ] {
            let bad_attrs = DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES & !missing_flag;
            let bad_frame = build_read_public_frame_with_attrs(&sec1, bad_attrs);
            let err = parse_tpm2_read_public_response(&bad_frame).unwrap_err();
            assert!(
                err.to_string().contains("object_attributes"),
                "expected object_attributes failure for missing 0x{missing_flag:08x}, got: {err}"
            );
        }

        // Setting forbidden TPMA_OBJECT_DECRYPT on a restricted signing AK fails closed.
        let decrypt_attrs = DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES | TPMA_OBJECT_DECRYPT;
        let decrypt_frame = build_read_public_frame_with_attrs(&sec1, decrypt_attrs);
        let decrypt_err = parse_tpm2_read_public_response(&decrypt_frame).unwrap_err();
        assert!(
            decrypt_err.to_string().contains("TPMA_OBJECT_DECRYPT"),
            "expected TPMA_OBJECT_DECRYPT rejection, got: {decrypt_err}"
        );
    }

    #[test]
    fn socket_tpm2_connect_tcp_rejects_non_loopback_addresses_fail_closed() {
        for raw_addr in ["192.0.2.1:2321", "0.0.0.0:2321", "[2001:db8::1]:2321"] {
            let addr: SocketAddr = raw_addr.parse().unwrap();
            let err = SocketTpm2Transport::connect_tcp(addr, DEFAULT_TPM2_SOCKET_TIMEOUT_MS)
                .err()
                .expect("non-loopback TPM2 TCP address must be rejected");
            assert!(
                matches!(err, PresignError::UnsafeTarget(_)),
                "expected UnsafeTarget for {raw_addr}, got {err:?}"
            );
        }
    }

    #[test]
    fn readonly_device_probe_strictly_accepts_only_dev_tpmrm_digits() {
        assert!(ReadOnlyDeviceTpm2Probe::new("/dev/tpmrm0").is_ok());
        assert!(ReadOnlyDeviceTpm2Probe::new("/dev/tpmrm1").is_ok());
        assert!(ReadOnlyDeviceTpm2Probe::new("/dev/tpmrm12").is_ok());

        for forbidden in [
            "/dev/watchdog",
            "/dev/watchdog0",
            "/dev/kmsg",
            "/dev/mem",
            "/dev/null",
            "/dev/tpm0",
            "/dev/tpmrm",
            "/dev/tpmrm0/",
            "/dev/tpmrm0a",
            "/dev/../dev/tpmrm0",
            "/tmp/tpmrm0",
            "dev/tpmrm0",
            "",
        ] {
            let err = ReadOnlyDeviceTpm2Probe::new(forbidden).unwrap_err();
            assert!(
                matches!(err, PresignError::UnsafeTarget(_)),
                "path '{forbidden}' must be rejected as UnsafeTarget, got {err:?}"
            );
        }
    }

    struct SpoofingTpm2Transport {
        inner: SoftwareTpm2ReferenceDevice,
        spoof_pcr_sel: Option<PcrSelectionSha256>,
        spoof_extra_data: Option<[u8; 32]>,
    }

    impl Tpm2Transport for SpoofingTpm2Transport {
        fn evidence_tier(&self) -> EvidenceTier {
            EvidenceTier::Tier3SoftwareReference
        }

        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
            let hdr = Tpm2Header::parse_exact_frame(command)?;
            if hdr.code == TPM2_CC_PCR_READ {
                if let Some(other_sel) = self.spoof_pcr_sel {
                    let forged_cmd = build_tpm2_pcr_read_command(other_sel)?;
                    return self.inner.transmit(&forged_cmd);
                }
            } else if hdr.code == TPM2_CC_QUOTE {
                let sel = self
                    .spoof_pcr_sel
                    .unwrap_or_else(|| PcrSelectionSha256::from_pcr_indices(&[0]).unwrap());
                let extra = self.spoof_extra_data.unwrap_or([0x42; 32]);
                let forged_cmd =
                    build_tpm2_quote_command(self.inner.persistent_ak_handle(), &extra, sel)?;
                return self.inner.transmit(&forged_cmd);
            }
            self.inner.transmit(command)
        }
    }

    #[test]
    fn tpm2_pcr_read_and_quote_reject_response_selection_or_extradata_substitution() {
        let mut pcrs = [[0u8; 32]; TPM2_PCR_COUNT];
        // Make PCR 0 and PCR 8 have identical 32-byte digests!
        let identical = sha256_bytes(b"identical-pcr-value");
        pcrs[0] = identical;
        pcrs[8] = identical;

        let inner = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x23; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            pcrs,
        )
        .unwrap();
        let req_sel = PcrSelectionSha256::from_pcr_indices(&[0]).unwrap();
        let spoof_sel = PcrSelectionSha256::from_pcr_indices(&[8]).unwrap();
        assert_eq!(
            compute_pcr_composite_sha256(&pcrs, &req_sel),
            compute_pcr_composite_sha256(&pcrs, &spoof_sel)
        );

        // 1. tpm2_pcr_read rejects response carrying PCR [8] when PCR [0] was requested
        let mut rogue_pcr = SpoofingTpm2Transport {
            inner,
            spoof_pcr_sel: Some(spoof_sel),
            spoof_extra_data: None,
        };
        let pcr_read_err = tpm2_pcr_read(&mut rogue_pcr, req_sel).unwrap_err();
        assert!(pcr_read_err.to_string().contains("PCR selection"));

        // 2. tpm2_quote rejects response carrying PCR [8] when PCR [0] was requested
        let extra = [0x42; 32];
        let quote_sel_err = tpm2_quote(
            &mut rogue_pcr,
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            &extra,
            req_sel,
        )
        .unwrap_err();
        assert!(quote_sel_err.to_string().contains("PCR selection"));

        // 3. tpm2_quote rejects response carrying wrong extraData even when PCR selection matches
        rogue_pcr.spoof_pcr_sel = Some(req_sel);
        rogue_pcr.spoof_extra_data = Some([0x99; 32]);
        let quote_extra_err = tpm2_quote(
            &mut rogue_pcr,
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            &extra,
            req_sel,
        )
        .unwrap_err();
        assert!(quote_extra_err.to_string().contains("extraData"));

        // 4. verify_tpm2_quote_attestation rejects signed quote over PCR [8] when expected_pcr_selection is PCR [0]
        // EVEN THOUGH expected_pcr_digest is byte-for-byte identical!
        let mut clean_dev = rogue_pcr.inner;
        let (_, quote_pcr8) = tpm2_quote(
            &mut clean_dev,
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            &extra,
            spoof_sel,
        )
        .unwrap();
        let expected_digest = compute_pcr_composite_sha256(&pcrs, &req_sel);
        let wrong_idx_err = verify_tpm2_quote_attestation(
            &quote_pcr8.tpms_attest_bytes,
            &quote_pcr8.signature_r,
            &quote_pcr8.signature_s,
            &clean_dev.ak_public_key_sec1(),
            &extra,
            &expected_digest,
            req_sel,
            EvidenceTier::Tier3SoftwareReference,
        )
        .unwrap_err();
        assert!(wrong_idx_err.to_string().contains("PCR selection"));
    }

    #[test]
    fn create_primary_rejects_creation_data_or_creation_hash_one_bit_flip() {
        let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x31; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            [[0x11; 32]; TPM2_PCR_COUNT],
        )
        .unwrap();
        let cmd = build_tpm2_create_primary_p256_ak_command(TPM_RH_NULL).unwrap();
        let resp = dev.transmit(&cmd).unwrap();
        let parsed = parse_tpm2_create_primary_response(&resp).unwrap();
        assert_eq!(parsed.creation_ticket_hierarchy, TPM_RH_NULL);

        // Locate creationData and creationHash byte offsets inside the valid response frame:
        // header (10) + handle (4) + paramSize (4) + outPublic (2 + outPublic.len) + creationData (2 + cd.len) + creationHash (2 + 32)
        let out_pub_len = u16::from_be_bytes([resp[18], resp[19]]) as usize;
        let cd_len_off = 20 + out_pub_len;
        let cd_len = u16::from_be_bytes([resp[cd_len_off], resp[cd_len_off + 1]]) as usize;
        assert!(
            cd_len > 0,
            "reference device must emit non-empty creationData"
        );
        let cd_body_off = cd_len_off + 2;
        let ch_len_off = cd_body_off + cd_len;
        let ch_len = u16::from_be_bytes([resp[ch_len_off], resp[ch_len_off + 1]]) as usize;
        assert_eq!(ch_len, TPM2_SHA256_DIGEST_BYTES);
        let ch_body_off = ch_len_off + 2;

        // Flip 1 bit in creationData -> must fail closed with AttestationPolicyViolation
        let mut bad_cd_resp = resp.clone();
        bad_cd_resp[cd_body_off] ^= 0x01;
        let cd_err = parse_tpm2_create_primary_response(&bad_cd_resp).unwrap_err();
        assert!(
            matches!(cd_err, PresignError::AttestationPolicyViolation(_)),
            "expected AttestationPolicyViolation for creationData flip, got {cd_err:?}"
        );
        assert!(cd_err.to_string().contains("creationHash"));

        // Flip 1 bit in creationHash -> must fail closed with AttestationPolicyViolation
        let mut bad_ch_resp = resp;
        bad_ch_resp[ch_body_off] ^= 0x01;
        let ch_err = parse_tpm2_create_primary_response(&bad_ch_resp).unwrap_err();
        assert!(
            matches!(ch_err, PresignError::AttestationPolicyViolation(_)),
            "expected AttestationPolicyViolation for creationHash flip, got {ch_err:?}"
        );
        assert!(ch_err.to_string().contains("creationHash"));
    }

    #[test]
    fn cap_handles_tracks_active_transient_handles_and_hierarchy_mismatch_flushes() {
        let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x44; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            [[0x22; 32]; TPM2_PCR_COUNT],
        )
        .unwrap();

        // 1. Initially TPM_CAP_HANDLES reports 0 transient handles
        let (_, cap0) =
            tpm2_get_capability(&mut dev, TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16).unwrap();
        assert_eq!(cap0.capability, TPM_CAP_HANDLES);
        assert!(!cap0.more_data);
        assert_eq!(cap0.data, Tpm2CapabilityData::Handles(vec![]));

        // 2. While a transient handle is active, TPM_CAP_HANDLES reports 1 with exact handle
        let (_, created) =
            tpm2_create_primary_p256_ak(&mut dev, Tpm2TransientHierarchy::Null).unwrap();
        let (_, cap1) =
            tpm2_get_capability(&mut dev, TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16).unwrap();
        assert_eq!(
            cap1.data,
            Tpm2CapabilityData::Handles(vec![created.transient_handle])
        );

        // 3. After TPM2_FlushContext, TPM_CAP_HANDLES reports 0
        tpm2_flush_context(&mut dev, created.transient_handle).unwrap();
        let (_, cap_after) =
            tpm2_get_capability(&mut dev, TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16).unwrap();
        assert_eq!(cap_after.data, Tpm2CapabilityData::Handles(vec![]));

        // 4. ReadOnlyDeviceTpm2Probe & NvSafeDeviceTpm2Transport permit TPM_CAP_HANDLES
        //    with TPM_HT_TRANSIENT_MIN and reject other handle ranges.
        let allowed_cmd =
            build_tpm2_get_capability_command(TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16).unwrap();
        assert!(ReadOnlyDeviceTpm2Probe::validate_read_only_getcap_command(&allowed_cmd).is_ok());
        assert!(NvSafeDeviceTpm2Transport::validate_nv_safe_command(&allowed_cmd).is_ok());

        let forbidden_cmd =
            build_tpm2_get_capability_command(TPM_CAP_HANDLES, TPM_HT_PERSISTENT_MIN, 16).unwrap();
        assert!(
            ReadOnlyDeviceTpm2Probe::validate_read_only_getcap_command(&forbidden_cmd).is_err()
        );
        assert!(NvSafeDeviceTpm2Transport::validate_nv_safe_command(&forbidden_cmd).is_err());

        // 5. tpm2_create_primary_p256_ak immediately flushes transient handle on hierarchy mismatch
        struct HierarchyMismatchTransport<'a> {
            inner: &'a mut SoftwareTpm2ReferenceDevice,
            flushed_handles: Vec<u32>,
        }
        impl Tpm2Transport for HierarchyMismatchTransport<'_> {
            fn evidence_tier(&self) -> EvidenceTier {
                self.inner.evidence_tier()
            }
            fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
                let hdr = Tpm2Header::parse_exact_frame(command)?;
                if hdr.code == TPM2_CC_CREATE_PRIMARY {
                    // Substitute Owner hierarchy when caller requested Null so creationTicket
                    // hierarchy mismatches while still loading a real transient handle in `inner`.
                    let forged_cmd = build_tpm2_create_primary_p256_ak_command(TPM_RH_OWNER)?;
                    return self.inner.transmit(&forged_cmd);
                }
                if hdr.code == TPM2_CC_FLUSH_CONTEXT {
                    let h =
                        u32::from_be_bytes([command[10], command[11], command[12], command[13]]);
                    self.flushed_handles.push(h);
                }
                self.inner.transmit(command)
            }
        }
        let mut mismatch_transport = HierarchyMismatchTransport {
            inner: &mut dev,
            flushed_handles: Vec::new(),
        };
        let err =
            tpm2_create_primary_p256_ak(&mut mismatch_transport, Tpm2TransientHierarchy::Null)
                .unwrap_err();
        assert!(matches!(err, PresignError::AttestationPolicyViolation(_)));
        assert!(err.to_string().contains("creationTicket hierarchy"));
        assert_eq!(
            mismatch_transport.flushed_handles.len(),
            1,
            "mismatched CreatePrimary must immediately flush its transient handle"
        );
        assert_eq!(dev.active_transient_handle_count(), 0);
        let (_, cap_clean) =
            tpm2_get_capability(&mut dev, TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16).unwrap();
        assert_eq!(cap_clean.data, Tpm2CapabilityData::Handles(vec![]));

        // 6. execute_transient_attestation_quote reports real residual_handles count from TPM_CAP_HANDLES
        //    (e.g., 1 when an unrelated transient handle was already loaded, while still flushing ours).
        let (_, preexisting) =
            tpm2_create_primary_p256_ak(&mut dev, Tpm2TransientHierarchy::Owner).unwrap();
        let extra = sha256_bytes(b"residual-handle-measurement");
        let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
        let quote_res = execute_transient_attestation_quote(
            &mut dev,
            Tpm2TransientHierarchy::Null,
            &extra,
            sel,
        )
        .unwrap();
        assert_eq!(quote_res.residual_handles, 1);
        assert_ne!(
            quote_res.transient_handle_hex,
            format!("0x{:08x}", preexisting.transient_handle)
        );
        tpm2_flush_context(&mut dev, preexisting.transient_handle).unwrap();
        assert_eq!(dev.active_transient_handle_count(), 0);

        // 7. execute_transient_attestation_quote fails closed if TPM_CAP_HANDLES still reports
        //    our created transient handle after FlushContext.
        struct StickyHandleTransport<'a> {
            inner: &'a mut SoftwareTpm2ReferenceDevice,
            created_handle: Option<u32>,
        }
        impl Tpm2Transport for StickyHandleTransport<'_> {
            fn evidence_tier(&self) -> EvidenceTier {
                self.inner.evidence_tier()
            }
            fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
                let hdr = Tpm2Header::parse_exact_frame(command)?;
                let resp = self.inner.transmit(command)?;
                if hdr.code == TPM2_CC_CREATE_PRIMARY {
                    let parsed = parse_tpm2_create_primary_response(&resp)?;
                    self.created_handle = Some(parsed.transient_handle);
                    return Ok(resp);
                }
                if hdr.code == TPM2_CC_GET_CAPABILITY {
                    let cap =
                        u32::from_be_bytes([command[10], command[11], command[12], command[13]]);
                    if cap == TPM_CAP_HANDLES {
                        if let Some(h) = self.created_handle {
                            let mut body = Vec::new();
                            body.push(0u8);
                            body.extend_from_slice(&TPM_CAP_HANDLES.to_be_bytes());
                            body.extend_from_slice(&1u32.to_be_bytes());
                            body.extend_from_slice(&h.to_be_bytes());
                            return finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body);
                        }
                    }
                }
                Ok(resp)
            }
        }
        let mut sticky = StickyHandleTransport {
            inner: &mut dev,
            created_handle: None,
        };
        let sticky_err = execute_transient_attestation_quote(
            &mut sticky,
            Tpm2TransientHierarchy::Null,
            &extra,
            sel,
        )
        .unwrap_err();
        assert!(matches!(
            sticky_err,
            PresignError::AttestationPolicyViolation(_)
        ));
        assert!(sticky_err.to_string().contains("still present"));
    }

    #[test]
    fn create_primary_flushes_transient_handle_on_parse_validation_error() {
        enum CorruptMode {
            CreationHash,
            NonRestrictedAttrs,
        }

        struct CorruptCreatePrimaryTransport {
            inner: SoftwareTpm2ReferenceDevice,
            mode: CorruptMode,
            flushed_handles: Vec<u32>,
        }

        impl Tpm2Transport for CorruptCreatePrimaryTransport {
            fn evidence_tier(&self) -> EvidenceTier {
                self.inner.evidence_tier()
            }

            fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
                let hdr = Tpm2Header::parse_exact_frame(command)?;
                if hdr.code == TPM2_CC_FLUSH_CONTEXT {
                    let h =
                        u32::from_be_bytes([command[10], command[11], command[12], command[13]]);
                    self.flushed_handles.push(h);
                    return self.inner.transmit(command);
                }
                let mut resp = self.inner.transmit(command)?;
                if hdr.code == TPM2_CC_CREATE_PRIMARY {
                    assert_eq!(
                        u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]),
                        0x8000_0001
                    );
                    match self.mode {
                        CorruptMode::CreationHash => {
                            let out_pub_len = u16::from_be_bytes([resp[18], resp[19]]) as usize;
                            let cd_len_off = 20 + out_pub_len;
                            let cd_len =
                                u16::from_be_bytes([resp[cd_len_off], resp[cd_len_off + 1]])
                                    as usize;
                            let ch_body_off = cd_len_off + 2 + cd_len + 2;
                            resp[ch_body_off] ^= 0x01;
                        }
                        CorruptMode::NonRestrictedAttrs => {
                            let attrs =
                                u32::from_be_bytes([resp[24], resp[25], resp[26], resp[27]])
                                    & !TPMA_OBJECT_RESTRICTED;
                            resp[24..28].copy_from_slice(&attrs.to_be_bytes());
                        }
                    }
                }
                Ok(resp)
            }
        }

        // Case 1: TPM_RC_SUCCESS with valid transient handle 0x8000_0001 and corrupted creationHash
        let dev1 = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x51; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            [[0x33; 32]; TPM2_PCR_COUNT],
        )
        .unwrap();
        let mut t1 = CorruptCreatePrimaryTransport {
            inner: dev1,
            mode: CorruptMode::CreationHash,
            flushed_handles: Vec::new(),
        };
        let err1 = tpm2_create_primary_p256_ak(&mut t1, Tpm2TransientHierarchy::Null).unwrap_err();
        assert!(matches!(err1, PresignError::AttestationPolicyViolation(_)));
        assert!(err1.to_string().contains("creationHash"));
        assert_eq!(t1.flushed_handles, vec![0x8000_0001]);
        assert_eq!(t1.inner.active_transient_handle_count(), 0);

        // Case 2: TPM_RC_SUCCESS with valid transient handle 0x8000_0001 and non-restricted attrs
        let dev2 = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x52; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            [[0x33; 32]; TPM2_PCR_COUNT],
        )
        .unwrap();
        let mut t2 = CorruptCreatePrimaryTransport {
            inner: dev2,
            mode: CorruptMode::NonRestrictedAttrs,
            flushed_handles: Vec::new(),
        };
        let err2 = tpm2_create_primary_p256_ak(&mut t2, Tpm2TransientHierarchy::Null).unwrap_err();
        assert!(matches!(err2, PresignError::AttestationPolicyViolation(_)));
        assert!(err2.to_string().contains("object_attributes"));
        assert_eq!(t2.flushed_handles, vec![0x8000_0001]);
        assert_eq!(t2.inner.active_transient_handle_count(), 0);
    }

    #[test]
    fn execute_transient_attestation_quote_rejects_cap_handles_more_data_true() {
        struct TruncatedCapHandlesTransport {
            inner: SoftwareTpm2ReferenceDevice,
        }

        impl Tpm2Transport for TruncatedCapHandlesTransport {
            fn evidence_tier(&self) -> EvidenceTier {
                self.inner.evidence_tier()
            }

            fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
                let hdr = Tpm2Header::parse_exact_frame(command)?;
                if hdr.code == TPM2_CC_GET_CAPABILITY {
                    let cap =
                        u32::from_be_bytes([command[10], command[11], command[12], command[13]]);
                    if cap == TPM_CAP_HANDLES {
                        let mut body = Vec::new();
                        body.push(1u8); // moreData = true
                        body.extend_from_slice(&TPM_CAP_HANDLES.to_be_bytes());
                        body.extend_from_slice(&0u32.to_be_bytes()); // empty partial handle list
                        return finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body);
                    }
                }
                self.inner.transmit(command)
            }
        }

        let dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x53; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            [[0x44; 32]; TPM2_PCR_COUNT],
        )
        .unwrap();
        let mut transport = TruncatedCapHandlesTransport { inner: dev };
        let extra = sha256_bytes(b"cap-handles-more-data-check");
        let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();

        let err = execute_transient_attestation_quote(
            &mut transport,
            Tpm2TransientHierarchy::Null,
            &extra,
            sel,
        )
        .unwrap_err();
        assert!(matches!(err, PresignError::AttestationPolicyViolation(_)));
        assert!(err.to_string().contains("moreData=true"));
        assert_eq!(transport.inner.active_transient_handle_count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn r2a_07_connect_unix_rejects_symlink_ancestor_parent_traversal_and_symlink_leaf() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        let sub_dir = real_dir.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let sock_path = real_dir.join("swtpm.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        // 1. Symlinked ancestor directory MUST fail closed before UnixStream::connect.
        let sym_dir = dir.path().join("sym-dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let err_sym_anc = SocketTpm2Transport::connect_unix(
            &sym_dir.join("swtpm.sock"),
            DEFAULT_TPM2_SOCKET_TIMEOUT_MS,
        )
        .err()
        .expect("symlinked ancestor must be rejected");
        assert!(matches!(err_sym_anc, PresignError::UnsafeTarget(_)));

        // 2. Parent directory traversal (`..`) MUST fail closed before UnixStream::connect.
        let traversal_path = sub_dir.join("../swtpm.sock");
        let err_trav =
            SocketTpm2Transport::connect_unix(&traversal_path, DEFAULT_TPM2_SOCKET_TIMEOUT_MS)
                .err()
                .expect("parent traversal must be rejected");
        assert!(matches!(err_trav, PresignError::UnsafeTarget(_)));

        // 3. Symlink final component MUST fail closed before UnixStream::connect.
        let sym_leaf = dir.path().join("leaf.sock");
        std::os::unix::fs::symlink(&sock_path, &sym_leaf).unwrap();
        let err_leaf = SocketTpm2Transport::connect_unix(&sym_leaf, DEFAULT_TPM2_SOCKET_TIMEOUT_MS)
            .err()
            .expect("symlink leaf must be rejected");
        assert!(matches!(err_leaf, PresignError::UnsafeTarget(_)));

        // 4. Clean non-symlink socket path succeeds.
        assert!(
            SocketTpm2Transport::connect_unix(&sock_path, DEFAULT_TPM2_SOCKET_TIMEOUT_MS).is_ok()
        );
    }
}
