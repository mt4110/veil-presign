#![forbid(unsafe_code)]
//! Pure-Rust TCG TPM 2.0 Library Specification (Part 2 & Part 3) command framing,
//! response parsing, `TPMS_ATTEST` Quote + SHA-256 PCR verification, and tiered
//! transports (`Lv 63`, `#![forbid(unsafe_code)]`, zero extra dependencies).

use crate::canonical::{ct_eq_32, decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id};
use crate::linux_hw_rot::LINUX_HW_PUBLIC_KEY_SCHEMA_V1;
use crate::rotation::{read_bounded_regular_string, write_atomic_regular_file};
use crate::types::PresignError;
use p256::ecdsa::{
    signature::{Signer as P256Signer, Verifier as P256Verifier},
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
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

pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
pub const TPM_RC_FAILURE: u32 = 0x0000_0101;
pub const TPM_RC_COMMAND_CODE: u32 = 0x0000_0143;
pub const TPM_RC_VALUE: u32 = 0x0000_0084;
pub const TPM_RC_HANDLE: u32 = 0x0000_008B;
pub const TPM_RC_SIZE: u32 = 0x0000_0095;

pub const TPM2_CC_QUOTE: u32 = 0x0000_0158;
pub const TPM2_CC_READ_PUBLIC: u32 = 0x0000_0173;
pub const TPM2_CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const TPM2_CC_PCR_READ: u32 = 0x0000_017E;

#[allow(non_upper_case_globals)]
pub const TPM2_CC_Quote: u32 = TPM2_CC_QUOTE;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_ReadPublic: u32 = TPM2_CC_READ_PUBLIC;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_GetCapability: u32 = TPM2_CC_GET_CAPABILITY;
#[allow(non_upper_case_globals)]
pub const TPM2_CC_PCR_Read: u32 = TPM2_CC_PCR_READ;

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
pub const TPM_RS_PW: u32 = 0x4000_0009;

pub const TPM_HT_PERSISTENT_MIN: u32 = 0x8100_0000;
pub const TPM_HT_PERSISTENT_MAX: u32 = 0x81FF_FFFF;
pub const DEFAULT_TPM2_PERSISTENT_AK_HANDLE: u32 = 0x8101_0001;

/// Mandatory TCG TPM 2.0 Part 2 `TPMA_OBJECT` bits for a non-duplicable restricted signing AK.
pub const TPMA_OBJECT_FIXED_TPM: u32 = 0x0000_0002;
pub const TPMA_OBJECT_FIXED_PARENT: u32 = 0x0000_0010;
pub const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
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
pub const MAX_TPM2_FILE_BYTES: u64 = 32 * 1024;
pub const MAX_TPM2B_NAME_BYTES: usize = 68;
pub const MAX_TPM2B_EXTRA_DATA_BYTES: usize = 64;
pub const MAX_CAPABILITY_PROPERTIES: u32 = 64;

/// Explicit hardware attestation evidence provenance tier.
/// Prevents conflating physical TPM 2.0 silicon, an isolated `swtpm` socket process,
/// and the in-process pure-Rust protocol reference device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTier {
    Tier1PhysicalHardware,
    Tier2IsolatedEmulator,
    Tier3SoftwareReference,
}

impl EvidenceTier {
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
    if capability != TPM_CAP_TPM_PROPERTIES && capability != TPM_CAP_PCRS {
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
    if tpmt_public_bytes.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_ReadPublic returned empty TPM2B_PUBLIC".to_owned(),
        ));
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
            "TPM2_ReadPublic AK object_attributes 0x{object_attributes:08x} missing mandatory restricted AK flags 0x{missing:08x} (required: fixedTPM|fixedParent|sensitiveDataOrigin|restricted|sign_encrypt)"
        )));
    }
    if (object_attributes & TPMA_OBJECT_DECRYPT) != 0 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "TPM2_ReadPublic AK object_attributes 0x{object_attributes:08x} sets forbidden TPMA_OBJECT_DECRYPT (0x{TPMA_OBJECT_DECRYPT:08x}) on restricted signing AK"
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
    let x = pcur.read_tpm2b(32, "ecc_x")?;
    let y = pcur.read_tpm2b(32, "ecc_y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2 P-256 public point coordinates must each be 32 bytes".to_owned(),
        ));
    }
    pcur.finish_empty("TPMT_PUBLIC")?;

    let mut public_key_sec1 = [0u8; 65];
    public_key_sec1[0] = 0x04;
    public_key_sec1[1..33].copy_from_slice(x);
    public_key_sec1[33..65].copy_from_slice(y);
    validate_uncompressed_p256_sec1(&public_key_sec1)?;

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

pub fn build_tpm2_quote_command(
    sign_handle: u32,
    extra_data: &[u8],
    selection: PcrSelectionSha256,
) -> Result<Vec<u8>, PresignError> {
    validate_persistent_handle(sign_handle)?;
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
    body.push(0x01); // continueSession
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
    let r_raw = pcur.read_tpm2b(32, "signatureR")?;
    let s_raw = pcur.read_tpm2b(32, "signatureS")?;
    if r_raw.len() != 32 || s_raw.len() != 32 {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2_Quote P-256 ECDSA signature (r, s) must each be 32 bytes".to_owned(),
        ));
    }
    pcur.finish_empty("TPM2_Quote parameters")?;

    let mut signature_r = [0u8; 32];
    let mut signature_s = [0u8; 32];
    signature_r.copy_from_slice(r_raw);
    signature_s.copy_from_slice(s_raw);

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
        validate_key_id(&parsed.key_id)?;
        validate_key_id(&parsed.device_id)?;
        if let Some(handle) = parsed.persistent_handle {
            validate_persistent_handle(handle)?;
        }
        let sec1 =
            decode_hex_fixed::<65>(&parsed.ak_public_key_sec1_hex, "ak_public_key_sec1_hex")?;
        validate_uncompressed_p256_sec1(&sec1)?;
        let expected_pcr = match parsed.expected_pcr_digest_sha256.as_deref() {
            Some(h) => Some(decode_hex_fixed::<32>(h, "expected_pcr_digest_sha256")?),
            None => None,
        };
        Ok(PinnedTpm2AkKey {
            key_id: parsed.key_id,
            device_id: parsed.device_id,
            ak_public_key_sec1: sec1,
            expected_pcr_digest_sha256: expected_pcr,
            provisioned_evidence_tier: parsed.provisioned_evidence_tier,
        })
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

pub fn tpm2_quote(
    transport: &mut dyn Tpm2Transport,
    sign_handle: u32,
    extra_data: &[u8; 32],
    selection: PcrSelectionSha256,
) -> Result<(EvidenceTier, Tpm2QuoteResponse), PresignError> {
    let cmd = build_tpm2_quote_command(sign_handle, extra_data, selection)?;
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
        let _prop = cur.read_u32()?;
        let count = cur.read_u32()?;
        cur.finish_empty("TPM2_GetCapability command")?;
        if (cap != TPM_CAP_TPM_PROPERTIES && cap != TPM_CAP_PCRS)
            || count == 0
            || count > MAX_CAPABILITY_PROPERTIES
        {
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

/// Deterministic pure-Rust TPM 2.0 protocol reference device (`EvidenceTier::Tier3SoftwareReference`).
/// Processes authentic TCG TPM 2.0 wire frames (`GetCapability`, `PCR_Read`, `ReadPublic`, `Quote`)
/// and produces authentic `TPMS_ATTEST` + P-256 low-S ECDSA quotes.
pub struct SoftwareTpm2ReferenceDevice {
    ak_handle: u32,
    ak_signing_key: P256SigningKey,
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
        Ok(Self {
            ak_handle,
            ak_signing_key,
            pcrs,
            pcr_update_counter: 1,
            clock_ms: 1_800_000_000_000,
            reset_count: 1,
            restart_count: 0,
            firmware_version: 0x0002_0000_003F_0001,
        })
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
        body.push(0u8); // moreData = NO
        body.extend_from_slice(&capability.to_be_bytes());
        match capability {
            TPM_CAP_TPM_PROPERTIES => {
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
        if validate_persistent_handle(handle).is_err() || handle != self.ak_handle {
            return Ok(Self::build_error_response(TPM_RC_HANDLE));
        }

        let sec1 = self.ak_public_key_sec1();
        let tpmt = serialize_p256_tpmt_public(&sec1, DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES);
        let name = compute_tpm2_object_name(&tpmt);
        let qn = self.qualified_signer_name();

        let mut body = Vec::with_capacity(tpmt.len() + name.len() + qn.len() + 6);
        push_tpm2b(&mut body, &tpmt, 512, "outPublic")?;
        push_tpm2b(&mut body, &name, MAX_TPM2B_NAME_BYTES, "name")?;
        push_tpm2b(&mut body, &qn, MAX_TPM2B_NAME_BYTES, "qualifiedName")?;
        finalize_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
    }

    fn handle_quote(&mut self, tag: u16, payload: &[u8]) -> Result<Vec<u8>, PresignError> {
        if tag != TPM_ST_SESSIONS {
            return Ok(Self::build_error_response(TPM_RC_VALUE));
        }
        let mut cur = Tpm2Cursor::new(payload);
        let sign_handle = cur.read_u32()?;
        if validate_persistent_handle(sign_handle).is_err() || sign_handle != self.ak_handle {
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
        let attest = TpmsAttestQuote {
            qualified_signer: self.qualified_signer_name(),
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
        let raw_sig: P256Signature = self.ak_signing_key.sign(&attest_bytes);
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
            TPM2_CC_QUOTE => self.handle_quote(hdr.tag, payload),
            _ => Ok(Self::build_error_response(TPM_RC_COMMAND_CODE)),
        }
    }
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
}
