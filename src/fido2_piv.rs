#![forbid(unsafe_code)]
//! Pure-Rust FIDO2 / CTAP2 (`authenticatorData || clientDataHash` ES256) and
//! NIST SP 800-73-4 PIV hardware assertion protocol verifiers & deterministic
//! software reference authenticators (`Lv 63`, `#![forbid(unsafe_code)]`).

use crate::canonical::{ct_eq_32, decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id};
use crate::linux_hw_rot::LINUX_HW_PUBLIC_KEY_SCHEMA_V1;
use crate::rotation::{
    normalize_purpose_scopes, read_bounded_regular_string, validate_canonical_purpose_scopes,
    write_atomic_regular_file,
};
use crate::tpm2_protocol::{validate_uncompressed_p256_sec1, EvidenceTier};
use crate::types::PresignError;
use p256::ecdsa::{
    signature::{Signer as P256Signer, Verifier as P256Verifier},
    DerSignature, Signature as P256Signature, SigningKey as P256SigningKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

pub const FIDO2_ASSERTION_SCHEMA_V1: &str = "veil-fido2-assertion-v1";
pub const FIDO2_PUBLIC_KEY_SCHEMA_V1: &str = "veil-fido2-pubkey-v1";
pub const PIV_ASSERTION_SCHEMA_V1: &str = "veil-piv-assertion-v1";
pub const PIV_BINDING_DOMAIN_V1: &[u8] = b"VEIL_PIV_ASSERT_V1\0";

pub const FIDO2_MIN_AUTH_DATA_BYTES: usize = 37;
pub const FIDO2_MAX_AUTH_DATA_BYTES: usize = 1024;
pub const FIDO2_FLAG_UP: u8 = 0x01;
pub const FIDO2_FLAG_UV: u8 = 0x04;
pub const FIDO2_FLAG_BE: u8 = 0x08;
pub const FIDO2_FLAG_BS: u8 = 0x10;
pub const FIDO2_FLAG_AT: u8 = 0x40;
pub const FIDO2_FLAG_ED: u8 = 0x80;
pub const FIDO2_FORBIDDEN_SYNC_AND_RESERVED_FLAGS: u8 = 0x02 | FIDO2_FLAG_BE | FIDO2_FLAG_BS | 0x20;

pub const MAX_FIDO2_PIV_DER_SIG_BYTES: usize = 80;
pub const MAX_FIDO2_PIV_FILE_BYTES: u64 = 16 * 1024;
pub const MAX_RP_ID_BYTES: usize = 253;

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

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PresignError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| PresignError::InvalidField("field exceeds u32 length".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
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

pub fn validate_rp_id(rp_id: &str) -> Result<(), PresignError> {
    let bytes = rp_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_RP_ID_BYTES {
        return Err(PresignError::InvalidField(format!(
            "FIDO2 rp_id must be 1..={MAX_RP_ID_BYTES} bytes"
        )));
    }
    if bytes
        .iter()
        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    {
        return Err(PresignError::InvalidField(format!(
            "FIDO2 rp_id '{rp_id}' contains disallowed characters"
        )));
    }
    Ok(())
}

// ============================================================================
// FIDO2 / CTAP2 Assertion Protocol (WebAuthn ES256)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fido2AssertionV1 {
    pub schema: String,
    pub evidence_tier: EvidenceTier,
    pub key_id: String,
    pub device_id: String,
    pub rp_id: String,
    pub authenticator_data_hex: String,
    pub client_data_hash_hex: String,
    pub signature_der_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fido2PublicKeyFileV1 {
    pub schema: String,
    pub key_id: String,
    pub device_id: String,
    pub provisioned_evidence_tier: EvidenceTier,
    pub public_key_sec1_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub min_counter: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedFido2Key {
    pub key_id: String,
    pub device_id: String,
    pub provisioned_evidence_tier: EvidenceTier,
    pub public_key_sec1: [u8; 65],
    pub rp_id: Option<String>,
    pub min_counter: u32,
    pub purpose_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fido2VerificationReport {
    pub verified: bool,
    pub evidence_tier: EvidenceTier,
    pub key_id: String,
    pub device_id: String,
    pub rp_id: String,
    pub sign_count: u32,
    pub flags: u8,
    pub user_present: bool,
    pub user_verified: bool,
}

/// Construct a canonical 37-byte CTAP2 `authenticatorData` (`rpIdHash || flags || signCount`).
pub fn build_fido2_authenticator_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
) -> Result<[u8; FIDO2_MIN_AUTH_DATA_BYTES], PresignError> {
    validate_rp_id(rp_id)?;
    let rp_id_hash = sha256_bytes(rp_id.as_bytes());
    let mut out = [0u8; FIDO2_MIN_AUTH_DATA_BYTES];
    out[0..32].copy_from_slice(&rp_id_hash);
    out[32] = flags;
    out[33..37].copy_from_slice(&sign_count.to_be_bytes());
    Ok(out)
}

/// Fail-closed CTAP2/WebAuthn FIDO2 assertion verification:
/// - `authenticatorData` >= 37 bytes (`<= 1024 B`), rejecting unflagged trailing bytes when neither
///   `AT (0x40)` nor `ED (0x80)` is set.
/// - `rpIdHash` (`[0..32]`) matches `SHA-256(expected_rp_id)`.
/// - `flags` (`[32]`) has `UP (0x01)` set, and `UV (0x04)` set when `require_uv == true`.
/// - `signCount` (`[33..37]`) is strictly `>= 1` and `>= pinned.min_counter`.
/// - `clientDataHash` (32 B) matches `expected_client_data_hash`.
/// - P-256 ECDSA canonical **low-S** signature verifies over `authenticatorData || clientDataHash`.
pub fn verify_fido2_assertion(
    assertion: &Fido2AssertionV1,
    pinned: &PinnedFido2Key,
    expected_rp_id: &str,
    expected_client_data_hash: &[u8; 32],
    require_uv: bool,
) -> Result<Fido2VerificationReport, PresignError> {
    if assertion.schema != FIDO2_ASSERTION_SCHEMA_V1 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported FIDO2 assertion schema: expected {FIDO2_ASSERTION_SCHEMA_V1}, got {}",
            assertion.schema
        )));
    }
    if assertion.evidence_tier != pinned.provisioned_evidence_tier {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 assertion evidence_tier mismatch: claimed {}, pinned provisioned_evidence_tier {}",
            assertion.evidence_tier, pinned.provisioned_evidence_tier
        )));
    }
    validate_key_id(&assertion.key_id)?;
    validate_key_id(&assertion.device_id)?;
    validate_rp_id(expected_rp_id)?;
    validate_rp_id(&assertion.rp_id)?;
    validate_canonical_purpose_scopes(&pinned.purpose_scopes).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid purpose_scopes in pinned FIDO2 key: {e}"
        ))
    })?;
    validate_canonical_purpose_scopes(&assertion.purpose_scopes).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid purpose_scopes in FIDO2 assertion: {e}"
        ))
    })?;

    if assertion.key_id != pinned.key_id {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 assertion key_id mismatch: expected {}, got {}",
            pinned.key_id, assertion.key_id
        )));
    }
    if assertion.device_id != pinned.device_id {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 assertion device_id mismatch: expected {}, got {}",
            pinned.device_id, assertion.device_id
        )));
    }
    if assertion.rp_id != expected_rp_id {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 assertion rp_id '{}' does not match expected '{expected_rp_id}'",
            assertion.rp_id
        )));
    }
    if let Some(ref pinned_rp) = pinned.rp_id {
        if pinned_rp != expected_rp_id {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "pinned FIDO2 key rp_id '{pinned_rp}' conflicts with expected '{expected_rp_id}'"
            )));
        }
    }
    if pinned.purpose_scopes.is_empty() && !assertion.purpose_scopes.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 assertion claims purpose_scopes against an unscoped pinned key".to_owned(),
        ));
    }
    if !pinned.purpose_scopes.is_empty() && assertion.purpose_scopes.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 assertion omits required purpose_scopes for scoped pinned key".to_owned(),
        ));
    }
    for scope in &assertion.purpose_scopes {
        if !pinned.purpose_scopes.iter().any(|allowed| allowed == scope) {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "FIDO2 assertion claims unauthorized purpose_scope '{scope}'"
            )));
        }
    }

    let auth_data = decode_hex_bounded_lower(
        &assertion.authenticator_data_hex,
        "authenticator_data_hex",
        FIDO2_MAX_AUTH_DATA_BYTES,
    )
    .map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid authenticator_data_hex: {e}"))
    })?;
    if auth_data.len() < FIDO2_MIN_AUTH_DATA_BYTES {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 authenticatorData must be >= {FIDO2_MIN_AUTH_DATA_BYTES} bytes, got {}",
            auth_data.len()
        )));
    }

    let mut actual_rp_hash = [0u8; 32];
    actual_rp_hash.copy_from_slice(&auth_data[0..32]);
    let expected_rp_hash = sha256_bytes(expected_rp_id.as_bytes());
    if !ct_eq_32(&actual_rp_hash, &expected_rp_hash) {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 authenticatorData rpIdHash mismatch".to_owned(),
        ));
    }

    let flags = auth_data[32];
    if (flags & FIDO2_FLAG_AT) != 0 {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 assertion authenticatorData must not carry registration AT (0x40) flag"
                .to_owned(),
        ));
    }
    if (flags & FIDO2_FLAG_ED) != 0 {
        if auth_data.len() <= FIDO2_MIN_AUTH_DATA_BYTES {
            return Err(PresignError::AttestationPolicyViolation(
                "malformed FIDO2 authenticatorData: ED (0x80) flag set without extension bytes"
                    .to_owned(),
            ));
        }
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 assertion ED (0x80) unparsed CBOR extensions are rejected fail-closed"
                .to_owned(),
        ));
    }
    if (flags & FIDO2_FORBIDDEN_SYNC_AND_RESERVED_FLAGS) != 0 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 assertion authenticatorData sets forbidden backup/sync or reserved flags (0x{flags:02x}); only UP (0x01) and UV (0x04) are permitted"
        )));
    }
    if auth_data.len() != FIDO2_MIN_AUTH_DATA_BYTES {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 authenticatorData has {} extra trailing bytes without AT/ED flags",
            auth_data.len() - FIDO2_MIN_AUTH_DATA_BYTES
        )));
    }
    let user_present = (flags & FIDO2_FLAG_UP) != 0;
    if !user_present {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 authenticatorData missing required UP (0x01) User Present flag".to_owned(),
        ));
    }
    let user_verified = (flags & FIDO2_FLAG_UV) != 0;
    if require_uv && !user_verified {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 authenticatorData missing required UV (0x04) User Verified flag".to_owned(),
        ));
    }

    let mut cnt_bytes = [0u8; 4];
    cnt_bytes.copy_from_slice(&auth_data[33..37]);
    let sign_count = u32::from_be_bytes(cnt_bytes);
    if sign_count == 0 {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 signCount must be >= 1 (got 0)".to_owned(),
        ));
    }
    if sign_count < pinned.min_counter {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "FIDO2 signCount rollback detected: actual={sign_count} < required_min={}",
            pinned.min_counter
        )));
    }

    let client_data_hash = decode_hex_fixed::<32>(
        &assertion.client_data_hash_hex,
        "client_data_hash_hex",
    )
    .map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid client_data_hash_hex: {e}"))
    })?;
    if !ct_eq_32(&client_data_hash, expected_client_data_hash) {
        return Err(PresignError::AttestationPolicyViolation(
            "FIDO2 clientDataHash mismatch".to_owned(),
        ));
    }

    let verifying_key = validate_uncompressed_p256_sec1(&pinned.public_key_sec1).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid pinned FIDO2 P-256 key: {e}"))
    })?;
    let sig_der = decode_hex_bounded_lower(
        &assertion.signature_der_hex,
        "signature_der_hex",
        MAX_FIDO2_PIV_DER_SIG_BYTES,
    )
    .map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid signature_der_hex: {e}"))
    })?;
    let der = DerSignature::from_bytes(&sig_der).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid DER ECDSA signature in FIDO2 assertion: {e}"
        ))
    })?;
    let fixed_sig = P256Signature::try_from(der).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid P-256 ECDSA signature scalars in FIDO2 assertion: {e}"
        ))
    })?;
    let normalized = fixed_sig.normalize_s();
    if !ct_eq_slice(
        fixed_sig.to_bytes().as_slice(),
        normalized.to_bytes().as_slice(),
    ) {
        return Err(PresignError::AttestationPolicyViolation(
            "non-canonical high-S P-256 ECDSA signature rejected in FIDO2 assertion".to_owned(),
        ));
    }

    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    verifying_key
        .verify(&signed_payload, &fixed_sig)
        .map_err(|_| {
            PresignError::AttestationPolicyViolation(
                "FIDO2 ES256 signature verification failed over authenticatorData || clientDataHash"
                    .to_owned(),
            )
        })?;

    Ok(Fido2VerificationReport {
        verified: true,
        evidence_tier: assertion.evidence_tier,
        key_id: assertion.key_id.clone(),
        device_id: assertion.device_id.clone(),
        rp_id: assertion.rp_id.clone(),
        sign_count,
        flags,
        user_present,
        user_verified,
    })
}

pub fn save_fido2_assertion_file(
    path: &Path,
    assertion: &Fido2AssertionV1,
) -> Result<(), PresignError> {
    if assertion.schema != FIDO2_ASSERTION_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported FIDO2 assertion schema: {}",
            assertion.schema
        )));
    }
    validate_key_id(&assertion.key_id)?;
    validate_key_id(&assertion.device_id)?;
    validate_rp_id(&assertion.rp_id)?;
    validate_canonical_purpose_scopes(&assertion.purpose_scopes)?;
    let mut bytes = serde_json::to_vec_pretty(assertion)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o644)
}

pub fn load_fido2_assertion_file(path: &Path) -> Result<Fido2AssertionV1, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_FIDO2_PIV_FILE_BYTES)?;
    let parsed: Fido2AssertionV1 = serde_json::from_str(&raw)?;
    if parsed.schema != FIDO2_ASSERTION_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported FIDO2 assertion schema: expected {FIDO2_ASSERTION_SCHEMA_V1}, got {}",
            parsed.schema
        )));
    }
    Ok(parsed)
}

pub fn save_fido2_public_key_file(
    path: &Path,
    file: &Fido2PublicKeyFileV1,
) -> Result<(), PresignError> {
    if file.schema != FIDO2_PUBLIC_KEY_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported FIDO2 public key schema: {}",
            file.schema
        )));
    }
    validate_key_id(&file.key_id)?;
    validate_key_id(&file.device_id)?;
    if let Some(ref rp) = file.rp_id {
        validate_rp_id(rp)?;
    }
    validate_canonical_purpose_scopes(&file.purpose_scopes)?;
    let sec1 = decode_hex_fixed::<65>(&file.public_key_sec1_hex, "public_key_sec1_hex")?;
    validate_uncompressed_p256_sec1(&sec1)?;
    let mut bytes = serde_json::to_vec_pretty(file)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o644)
}

/// Load a pinned FIDO2 P-256 public key from `veil-fido2-pubkey-v1` (requiring an explicit
/// `provisioned_evidence_tier`).
pub fn load_fido2_public_key_file(path: &Path) -> Result<PinnedFido2Key, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_FIDO2_PIV_FILE_BYTES)?;
    let v: serde_json::Value = serde_json::from_str(&raw)?;
    let schema = v
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| PresignError::InvalidField("missing public key schema field".to_owned()))?;

    if schema == FIDO2_PUBLIC_KEY_SCHEMA_V1 {
        let parsed: Fido2PublicKeyFileV1 = serde_json::from_str(&raw)?;
        validate_key_id(&parsed.key_id)?;
        validate_key_id(&parsed.device_id)?;
        if let Some(ref rp) = parsed.rp_id {
            validate_rp_id(rp)?;
        }
        validate_canonical_purpose_scopes(&parsed.purpose_scopes)?;
        let sec1 = decode_hex_fixed::<65>(&parsed.public_key_sec1_hex, "public_key_sec1_hex")?;
        validate_uncompressed_p256_sec1(&sec1)?;
        Ok(PinnedFido2Key {
            key_id: parsed.key_id,
            device_id: parsed.device_id,
            provisioned_evidence_tier: parsed.provisioned_evidence_tier,
            public_key_sec1: sec1,
            rp_id: parsed.rp_id,
            min_counter: parsed.min_counter,
            purpose_scopes: parsed.purpose_scopes,
        })
    } else if schema == LINUX_HW_PUBLIC_KEY_SCHEMA_V1 {
        Err(PresignError::AttestationPolicyViolation(
            "legacy veil-linux-hw-pubkey-v1 lacks provisioned_evidence_tier; use veil-fido2-pubkey-v1"
                .to_owned(),
        ))
    } else {
        Err(PresignError::InvalidField(format!(
            "unsupported FIDO2 public key schema: {schema}"
        )))
    }
}

fn derive_fido2_piv_p256_key(
    domain: &[u8],
    seed: &[u8; 32],
) -> Result<P256SigningKey, PresignError> {
    for ctr in 0u8..=255 {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(seed);
        hasher.update([ctr]);
        let digest: [u8; 32] = hasher.finalize().into();
        if let Ok(sk) = P256SigningKey::from_bytes(&digest.into()) {
            return Ok(sk);
        }
    }
    Err(PresignError::InvalidKey(
        "failed to derive deterministic P-256 key".to_owned(),
    ))
}

fn next_atomic_counter(counter: &AtomicU32, label: &'static str) -> Result<u32, PresignError> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        let next = current.checked_add(1).ok_or_else(|| {
            PresignError::ExternalSigner(format!("{label} monotonic counter overflow"))
        })?;
        match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(actual) => current = actual,
        }
    }
}

/// Deterministic software reference CTAP2/FIDO2 authenticator (`EvidenceTier::Tier3SoftwareReference`).
pub struct SoftwareFido2Authenticator {
    key_id: String,
    device_id: String,
    rp_id: String,
    signing_key: P256SigningKey,
    purpose_scopes: Vec<String>,
    counter: AtomicU32,
}

impl SoftwareFido2Authenticator {
    pub fn from_deterministic_seed(
        key_id: impl Into<String>,
        device_id: impl Into<String>,
        rp_id: impl Into<String>,
        seed: [u8; 32],
        purpose_scopes: Vec<String>,
    ) -> Result<Self, PresignError> {
        let key_id = key_id.into();
        let device_id = device_id.into();
        let rp_id = rp_id.into();
        validate_key_id(&key_id)?;
        validate_key_id(&device_id)?;
        validate_rp_id(&rp_id)?;
        let normalized_scopes = normalize_purpose_scopes(&purpose_scopes)?;
        let signing_key = derive_fido2_piv_p256_key(b"VEIL_SW_FIDO2_REF_P256_V1\0", &seed)?;
        Ok(Self {
            key_id,
            device_id,
            rp_id,
            signing_key,
            purpose_scopes: normalized_scopes,
            counter: AtomicU32::new(0),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn purpose_scopes(&self) -> &[String] {
        &self.purpose_scopes
    }

    pub fn public_key_sec1(&self) -> [u8; 65] {
        let sec1 = self.signing_key.verifying_key().to_sec1_point(false);
        sec1.as_bytes()
            .try_into()
            .expect("uncompressed P-256 SEC1 point is 65 bytes")
    }

    pub const fn evidence_tier(&self) -> EvidenceTier {
        EvidenceTier::Tier3SoftwareReference
    }

    pub fn pinned_key(&self, min_counter: u32) -> PinnedFido2Key {
        PinnedFido2Key {
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
            public_key_sec1: self.public_key_sec1(),
            rp_id: Some(self.rp_id.clone()),
            min_counter,
            purpose_scopes: self.purpose_scopes.clone(),
        }
    }

    pub fn public_key_file(&self, min_counter: u32) -> Fido2PublicKeyFileV1 {
        Fido2PublicKeyFileV1 {
            schema: FIDO2_PUBLIC_KEY_SCHEMA_V1.to_owned(),
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
            public_key_sec1_hex: encode_hex(&self.public_key_sec1()),
            rp_id: Some(self.rp_id.clone()),
            min_counter,
            purpose_scopes: self.purpose_scopes.clone(),
        }
    }

    pub fn sign_raw_authenticator_data(
        &self,
        auth_data: &[u8],
        client_data_hash: &[u8; 32],
    ) -> Result<Fido2AssertionV1, PresignError> {
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(auth_data);
        signed.extend_from_slice(client_data_hash);

        let raw_sig: P256Signature = self.signing_key.sign(&signed);
        let der_sig = raw_sig.normalize_s().to_der();

        Ok(Fido2AssertionV1 {
            schema: FIDO2_ASSERTION_SCHEMA_V1.to_owned(),
            evidence_tier: EvidenceTier::Tier3SoftwareReference,
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            rp_id: self.rp_id.clone(),
            authenticator_data_hex: encode_hex(auth_data),
            client_data_hash_hex: encode_hex(client_data_hash),
            signature_der_hex: encode_hex(der_sig.as_bytes()),
            purpose_scopes: self.purpose_scopes.clone(),
        })
    }

    pub fn sign_assertion(
        &self,
        client_data_hash: &[u8; 32],
        user_verified: bool,
    ) -> Result<Fido2AssertionV1, PresignError> {
        let flags = if user_verified {
            FIDO2_FLAG_UP | FIDO2_FLAG_UV
        } else {
            FIDO2_FLAG_UP
        };
        self.sign_assertion_with_flags(client_data_hash, flags)
    }

    pub fn sign_assertion_with_flags(
        &self,
        client_data_hash: &[u8; 32],
        flags: u8,
    ) -> Result<Fido2AssertionV1, PresignError> {
        let next_cnt = next_atomic_counter(&self.counter, "FIDO2")?;
        let auth_data = build_fido2_authenticator_data(&self.rp_id, flags, next_cnt)?;
        let mut signed = Vec::with_capacity(FIDO2_MIN_AUTH_DATA_BYTES + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(client_data_hash);

        let raw_sig: P256Signature = self.signing_key.sign(&signed);
        let der_sig = raw_sig.normalize_s().to_der();

        Ok(Fido2AssertionV1 {
            schema: FIDO2_ASSERTION_SCHEMA_V1.to_owned(),
            evidence_tier: EvidenceTier::Tier3SoftwareReference,
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            rp_id: self.rp_id.clone(),
            authenticator_data_hex: encode_hex(&auth_data),
            client_data_hash_hex: encode_hex(client_data_hash),
            signature_der_hex: encode_hex(der_sig.as_bytes()),
            purpose_scopes: self.purpose_scopes.clone(),
        })
    }
}

// ============================================================================
// NIST SP 800-73-4 PIV Hardware Assertion Protocol (`0x9a` / `0x9c` / `0x9d`)
// ============================================================================

/// Authorized NIST SP 800-73-4 PIV hardware key slots (`0x9a` Auth, `0x9c` Sign, `0x9d` KeyMgmt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PivSlot {
    /// `0x9a` — PIV Authentication
    #[serde(rename = "0x9a")]
    Authentication,
    /// `0x9c` — Digital Signature
    #[serde(rename = "0x9c")]
    DigitalSignature,
    /// `0x9d` — Key Management
    #[serde(rename = "0x9d")]
    KeyManagement,
}

impl PivSlot {
    pub const fn from_byte(slot: u8) -> Result<Self, &'static str> {
        match slot {
            0x9a => Ok(Self::Authentication),
            0x9c => Ok(Self::DigitalSignature),
            0x9d => Ok(Self::KeyManagement),
            _ => Err("unsupported PIV slot (allowed: 0x9a Auth, 0x9c Sign, 0x9d KeyMgmt)"),
        }
    }

    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Authentication => 0x9a,
            Self::DigitalSignature => 0x9c,
            Self::KeyManagement => 0x9d,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "0x9a",
            Self::DigitalSignature => "0x9c",
            Self::KeyManagement => "0x9d",
        }
    }
}

impl fmt::Display for PivSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PivAssertionV1 {
    pub schema: String,
    pub evidence_tier: EvidenceTier,
    pub key_id: String,
    pub device_id: String,
    pub slot_id: u8,
    pub binding_digest_hex: String,
    pub counter: u32,
    pub signature_der_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPivKey {
    pub key_id: String,
    pub device_id: String,
    pub provisioned_evidence_tier: EvidenceTier,
    pub slot: PivSlot,
    pub public_key_sec1: [u8; 65],
    pub min_counter: u32,
    pub purpose_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivVerificationReport {
    pub verified: bool,
    pub evidence_tier: EvidenceTier,
    pub key_id: String,
    pub device_id: String,
    pub slot: PivSlot,
    pub counter: u32,
}

pub fn piv_assertion_signing_bytes(
    evidence_tier: EvidenceTier,
    slot: PivSlot,
    key_id: &str,
    device_id: &str,
    purpose_scopes: &[String],
    binding_digest: &[u8; 32],
    counter: u32,
) -> Result<Vec<u8>, PresignError> {
    validate_key_id(key_id)?;
    validate_key_id(device_id)?;
    validate_canonical_purpose_scopes(purpose_scopes)?;

    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(PIV_BINDING_DOMAIN_V1);
    push_len_prefixed(&mut out, evidence_tier.as_str().as_bytes())?;
    out.push(slot.as_byte());
    push_len_prefixed(&mut out, key_id.as_bytes())?;
    push_len_prefixed(&mut out, device_id.as_bytes())?;
    let scope_len = u32::try_from(purpose_scopes.len())
        .map_err(|_| PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned()))?;
    out.extend_from_slice(&scope_len.to_be_bytes());
    for s in purpose_scopes {
        push_len_prefixed(&mut out, s.as_bytes())?;
    }
    out.extend_from_slice(binding_digest);
    out.extend_from_slice(&counter.to_be_bytes());
    Ok(out)
}

pub fn verify_piv_assertion(
    assertion: &PivAssertionV1,
    pinned: &PinnedPivKey,
    expected_binding_digest: &[u8; 32],
) -> Result<PivVerificationReport, PresignError> {
    if assertion.schema != PIV_ASSERTION_SCHEMA_V1 {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "unsupported PIV assertion schema: expected {PIV_ASSERTION_SCHEMA_V1}, got {}",
            assertion.schema
        )));
    }
    if assertion.evidence_tier != pinned.provisioned_evidence_tier {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "PIV assertion evidence_tier mismatch: claimed {}, pinned provisioned_evidence_tier {}",
            assertion.evidence_tier, pinned.provisioned_evidence_tier
        )));
    }
    let slot = PivSlot::from_byte(assertion.slot_id)
        .map_err(|msg| PresignError::AttestationPolicyViolation(msg.to_owned()))?;
    if slot != pinned.slot {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "PIV slot mismatch: expected {}, got {slot}",
            pinned.slot
        )));
    }
    validate_key_id(&assertion.key_id)?;
    validate_key_id(&assertion.device_id)?;
    validate_canonical_purpose_scopes(&pinned.purpose_scopes).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid purpose_scopes in pinned PIV key: {e}"
        ))
    })?;
    validate_canonical_purpose_scopes(&assertion.purpose_scopes).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid purpose_scopes in PIV assertion: {e}"
        ))
    })?;
    if assertion.key_id != pinned.key_id {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "PIV assertion key_id mismatch: expected {}, got {}",
            pinned.key_id, assertion.key_id
        )));
    }
    if assertion.device_id != pinned.device_id {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "PIV assertion device_id mismatch: expected {}, got {}",
            pinned.device_id, assertion.device_id
        )));
    }
    if pinned.purpose_scopes.is_empty() && !assertion.purpose_scopes.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(
            "PIV assertion claims purpose_scopes against an unscoped pinned key".to_owned(),
        ));
    }
    if !pinned.purpose_scopes.is_empty() && assertion.purpose_scopes.is_empty() {
        return Err(PresignError::AttestationPolicyViolation(
            "PIV assertion omits required purpose_scopes for scoped pinned key".to_owned(),
        ));
    }
    for scope in &assertion.purpose_scopes {
        if !pinned.purpose_scopes.iter().any(|allowed| allowed == scope) {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "PIV assertion claims unauthorized purpose_scope '{scope}'"
            )));
        }
    }

    let actual_digest = decode_hex_fixed::<32>(&assertion.binding_digest_hex, "binding_digest_hex")
        .map_err(|e| {
            PresignError::AttestationPolicyViolation(format!("invalid binding_digest_hex: {e}"))
        })?;
    if !ct_eq_32(&actual_digest, expected_binding_digest) {
        return Err(PresignError::AttestationPolicyViolation(
            "PIV binding_digest mismatch".to_owned(),
        ));
    }

    if assertion.counter == 0 {
        return Err(PresignError::AttestationPolicyViolation(
            "PIV monotonic counter must be >= 1 (got 0)".to_owned(),
        ));
    }
    if assertion.counter < pinned.min_counter {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "PIV monotonic counter rollback: actual={} < required_min={}",
            assertion.counter, pinned.min_counter
        )));
    }

    let verifying_key = validate_uncompressed_p256_sec1(&pinned.public_key_sec1).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid pinned PIV P-256 key: {e}"))
    })?;
    let sig_der = decode_hex_bounded_lower(
        &assertion.signature_der_hex,
        "signature_der_hex",
        MAX_FIDO2_PIV_DER_SIG_BYTES,
    )
    .map_err(|e| {
        PresignError::AttestationPolicyViolation(format!("invalid signature_der_hex: {e}"))
    })?;
    let der = DerSignature::from_bytes(&sig_der).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid DER ECDSA signature in PIV assertion: {e}"
        ))
    })?;
    let fixed_sig = P256Signature::try_from(der).map_err(|e| {
        PresignError::AttestationPolicyViolation(format!(
            "invalid P-256 ECDSA signature scalars in PIV assertion: {e}"
        ))
    })?;
    let normalized = fixed_sig.normalize_s();
    if !ct_eq_slice(
        fixed_sig.to_bytes().as_slice(),
        normalized.to_bytes().as_slice(),
    ) {
        return Err(PresignError::AttestationPolicyViolation(
            "non-canonical high-S P-256 ECDSA signature rejected in PIV assertion".to_owned(),
        ));
    }

    let signing_bytes = piv_assertion_signing_bytes(
        assertion.evidence_tier,
        slot,
        &assertion.key_id,
        &assertion.device_id,
        &assertion.purpose_scopes,
        &actual_digest,
        assertion.counter,
    )?;
    verifying_key
        .verify(&signing_bytes, &fixed_sig)
        .map_err(|_| {
            PresignError::AttestationPolicyViolation(
                "PIV P-256 ECDSA signature verification failed".to_owned(),
            )
        })?;

    Ok(PivVerificationReport {
        verified: true,
        evidence_tier: assertion.evidence_tier,
        key_id: assertion.key_id.clone(),
        device_id: assertion.device_id.clone(),
        slot,
        counter: assertion.counter,
    })
}

/// Deterministic software reference PIV smartcard (`EvidenceTier::Tier3SoftwareReference`).
pub struct SoftwarePivReferenceCard {
    key_id: String,
    device_id: String,
    slot: PivSlot,
    signing_key: P256SigningKey,
    purpose_scopes: Vec<String>,
    counter: AtomicU32,
}

impl SoftwarePivReferenceCard {
    pub fn from_deterministic_seed(
        key_id: impl Into<String>,
        device_id: impl Into<String>,
        slot: PivSlot,
        seed: [u8; 32],
        purpose_scopes: Vec<String>,
    ) -> Result<Self, PresignError> {
        let key_id = key_id.into();
        let device_id = device_id.into();
        validate_key_id(&key_id)?;
        validate_key_id(&device_id)?;
        let normalized_scopes = normalize_purpose_scopes(&purpose_scopes)?;
        let signing_key = derive_fido2_piv_p256_key(b"VEIL_SW_PIV_REF_P256_V1\0", &seed)?;
        Ok(Self {
            key_id,
            device_id,
            slot,
            signing_key,
            purpose_scopes: normalized_scopes,
            counter: AtomicU32::new(0),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn slot(&self) -> PivSlot {
        self.slot
    }

    pub fn purpose_scopes(&self) -> &[String] {
        &self.purpose_scopes
    }

    pub fn public_key_sec1(&self) -> [u8; 65] {
        let sec1 = self.signing_key.verifying_key().to_sec1_point(false);
        sec1.as_bytes()
            .try_into()
            .expect("uncompressed P-256 SEC1 point is 65 bytes")
    }

    pub const fn evidence_tier(&self) -> EvidenceTier {
        EvidenceTier::Tier3SoftwareReference
    }

    pub fn pinned_key(&self, min_counter: u32) -> PinnedPivKey {
        PinnedPivKey {
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
            slot: self.slot,
            public_key_sec1: self.public_key_sec1(),
            min_counter,
            purpose_scopes: self.purpose_scopes.clone(),
        }
    }

    pub fn sign_assertion(
        &self,
        binding_digest: &[u8; 32],
    ) -> Result<PivAssertionV1, PresignError> {
        let next_cnt = next_atomic_counter(&self.counter, "PIV")?;
        let signing_bytes = piv_assertion_signing_bytes(
            EvidenceTier::Tier3SoftwareReference,
            self.slot,
            &self.key_id,
            &self.device_id,
            &self.purpose_scopes,
            binding_digest,
            next_cnt,
        )?;
        let raw_sig: P256Signature = self.signing_key.sign(&signing_bytes);
        let der_sig = raw_sig.normalize_s().to_der();

        Ok(PivAssertionV1 {
            schema: PIV_ASSERTION_SCHEMA_V1.to_owned(),
            evidence_tier: EvidenceTier::Tier3SoftwareReference,
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            slot_id: self.slot.as_byte(),
            binding_digest_hex: encode_hex(binding_digest),
            counter: next_cnt,
            signature_der_hex: encode_hex(der_sig.as_bytes()),
            purpose_scopes: self.purpose_scopes.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fido2_rejects_at_flag_malformed_ed_flag_unparsed_ed_and_unscoped_pin_scope_claims() {
        let fido = SoftwareFido2Authenticator::from_deterministic_seed(
            "fido2-unit-k1",
            "fido2-unit-dev1",
            "veil.unit.local",
            [0x31; 32],
            vec!["breakglass".to_owned()],
        )
        .unwrap();
        let client_hash = sha256_bytes(b"unit-client-data");
        let pinned = fido.pinned_key(1);

        // 1. AT flag (0x40) in 37-byte authenticatorData -> rejected unconditionally
        let a_at37 = fido
            .sign_assertion_with_flags(&client_hash, FIDO2_FLAG_UP | FIDO2_FLAG_AT)
            .unwrap();
        let err_at37 =
            verify_fido2_assertion(&a_at37, &pinned, "veil.unit.local", &client_hash, false)
                .unwrap_err();
        assert!(err_at37.to_string().contains("AT (0x40)"));

        // 2. AT flag (0x40) with trailing attestedCredentialData bytes (> 37 B) -> still rejected unconditionally
        let base_at = build_fido2_authenticator_data(
            "veil.unit.local",
            FIDO2_FLAG_UP | FIDO2_FLAG_UV | FIDO2_FLAG_AT,
            2,
        )
        .unwrap();
        let mut extended_at = base_at.to_vec();
        extended_at.extend_from_slice(&[0xaa; 64]);
        let a_at_ext = fido
            .sign_raw_authenticator_data(&extended_at, &client_hash)
            .unwrap();
        let err_at_ext =
            verify_fido2_assertion(&a_at_ext, &pinned, "veil.unit.local", &client_hash, true)
                .unwrap_err();
        assert!(err_at_ext.to_string().contains("AT (0x40)"));

        // 3. Malformed 37-byte ED flag (0x80) with 0 extension bytes -> rejected fail-closed
        let a_ed37 = fido
            .sign_assertion_with_flags(&client_hash, FIDO2_FLAG_UP | FIDO2_FLAG_ED)
            .unwrap();
        let err_ed37 =
            verify_fido2_assertion(&a_ed37, &pinned, "veil.unit.local", &client_hash, false)
                .unwrap_err();
        assert!(err_ed37.to_string().contains("ED (0x80)"));

        // 4. Unparsed > 37-byte ED flag (0x80) -> rejected fail-closed
        let base_ed =
            build_fido2_authenticator_data("veil.unit.local", FIDO2_FLAG_UP | FIDO2_FLAG_ED, 3)
                .unwrap();
        let mut extended_ed = base_ed.to_vec();
        extended_ed.extend_from_slice(&[0xa1, 0x64, b't', b'e', b's', b't', 0xf5]);
        let a_ed_ext = fido
            .sign_raw_authenticator_data(&extended_ed, &client_hash)
            .unwrap();
        let err_ed_ext =
            verify_fido2_assertion(&a_ed_ext, &pinned, "veil.unit.local", &client_hash, false)
                .unwrap_err();
        assert!(err_ed_ext.to_string().contains("ED (0x80)"));

        // 4b. Cloud-synced passkey flags (BE=0x08, BS=0x10) and reserved bits (0x02, 0x20) -> rejected
        for forbidden_bits in [
            0x02u8,
            FIDO2_FLAG_BE,
            FIDO2_FLAG_BS,
            FIDO2_FLAG_BE | FIDO2_FLAG_BS,
            0x20u8,
        ] {
            let a_sync = fido
                .sign_assertion_with_flags(
                    &client_hash,
                    FIDO2_FLAG_UP | FIDO2_FLAG_UV | forbidden_bits,
                )
                .unwrap();
            let err_sync =
                verify_fido2_assertion(&a_sync, &pinned, "veil.unit.local", &client_hash, true)
                    .unwrap_err();
            assert!(
                err_sync
                    .to_string()
                    .contains("forbidden backup/sync or reserved flags"),
                "expected forbidden flag rejection for 0x{forbidden_bits:02x}, got: {err_sync}"
            );
        }

        // 5. Unscoped pin (`purpose_scopes: []`) MUST reject assertion claiming non-empty `purpose_scopes`
        let valid_scoped = fido.sign_assertion(&client_hash, true).unwrap();
        let mut unscoped_fido_pin = pinned.clone();
        unscoped_fido_pin.purpose_scopes.clear();
        let err_unscoped_fido = verify_fido2_assertion(
            &valid_scoped,
            &unscoped_fido_pin,
            "veil.unit.local",
            &client_hash,
            true,
        )
        .unwrap_err();
        assert!(err_unscoped_fido.to_string().contains("unscoped"));

        // 6. PIV unscoped pin (`purpose_scopes: []`) MUST reject assertion claiming non-empty `purpose_scopes`
        let piv = SoftwarePivReferenceCard::from_deterministic_seed(
            "piv-unit-k1",
            "piv-unit-dev1",
            PivSlot::Authentication,
            [0x42; 32],
            vec!["breakglass".to_owned()],
        )
        .unwrap();
        let piv_digest = sha256_bytes(b"unit-piv-digest");
        let piv_scoped_assertion = piv.sign_assertion(&piv_digest).unwrap();
        let mut unscoped_piv_pin = piv.pinned_key(1);
        unscoped_piv_pin.purpose_scopes.clear();
        let err_unscoped_piv =
            verify_piv_assertion(&piv_scoped_assertion, &unscoped_piv_pin, &piv_digest)
                .unwrap_err();
        assert!(err_unscoped_piv.to_string().contains("unscoped"));

        // 7. Rewriting `evidence_tier` to `tier1_physical_hardware` on PIV JSON fails closed BOTH on
        //    pin tier check AND (even if pin is forced to Tier1) on P-256 ECDSA signature verification!
        let piv_json = serde_json::to_string(&piv_scoped_assertion).unwrap();
        let forged_piv_json = piv_json.replace(
            "\"tier3_software_reference\"",
            "\"tier1_physical_hardware\"",
        );
        assert_ne!(piv_json, forged_piv_json);
        let forged_piv: PivAssertionV1 = serde_json::from_str(&forged_piv_json).unwrap();
        assert_eq!(
            forged_piv.evidence_tier,
            EvidenceTier::Tier1PhysicalHardware
        );

        let pin_tier_err =
            verify_piv_assertion(&forged_piv, &piv.pinned_key(1), &piv_digest).unwrap_err();
        assert!(pin_tier_err.to_string().contains("evidence_tier mismatch"));

        let mut tier1_forced_piv_pin = piv.pinned_key(1);
        tier1_forced_piv_pin.provisioned_evidence_tier = EvidenceTier::Tier1PhysicalHardware;
        let sig_err =
            verify_piv_assertion(&forged_piv, &tier1_forced_piv_pin, &piv_digest).unwrap_err();
        assert!(sig_err
            .to_string()
            .contains("signature verification failed"));
    }
}
