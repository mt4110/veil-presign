//! Linux Hardware Root of Trust (`HwTpm2` / `HwFido2`) attestation verifier,
//! deterministic software reference emulator, and strictly read-only host probe
//! (`Lv 54`, Pure Rust, `#![forbid(unsafe_code)]`, zero extra crate dependencies).

use crate::canonical::{
    ct_eq_32, decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id, DOMAIN_PREFIX,
};
use crate::external_signer::{
    decode_hex_variable, encode_base64_standard, AttestationTier, ExternalSignerRequest,
    ExternalSignerResponse, HardwareAttestationVerifier, MAX_SIGNER_RESPONSE_BYTES,
    SIGNER_DOMAIN_V1, SIGNER_REQ_SCHEMA_V1, SIGNER_RES_SCHEMA_V1,
};
use crate::rotation::{
    normalize_purpose_scopes, read_bounded_regular_string, validate_canonical_purpose_scopes,
    validate_purpose_scope, write_atomic_regular_file,
};
use crate::tpm2_protocol::{ReadOnlyDeviceTpm2Probe, Tpm2CapabilityProbeReport};
use crate::types::{PresignError, TrustedKey};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use p256::ecdsa::{
    signature::Verifier as P256Verifier, DerSignature, Signature as P256Signature,
    SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

pub const LINUX_HW_ATTESTATION_SCHEMA_V1: &str = "veil-linux-hw-attest-v1";
pub const LINUX_HW_PUBLIC_KEY_SCHEMA_V1: &str = "veil-linux-hw-pubkey-v1";
pub const LINUX_HW_BINDING_DOMAIN_V1: &[u8] = b"VEIL_LINUX_HW_ATTEST_V1\0";
pub const MAX_LINUX_HW_PUBKEY_FILE_BYTES: u64 = 8 * 1024;
pub const MAX_LINUX_HW_DER_SIG_BYTES: usize = 80;
pub const PROBE_MODE_READ_ONLY: &str = "read_only_probe";

const SIGNER_ALGORITHM_ED25519: &str = "ed25519";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxHwAttestationBlobV1 {
    pub schema: String,
    pub tier: AttestationTier,
    pub key_id: String,
    pub device_id: String,
    pub ed25519_public_key_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
    pub hw_public_key_sec1_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr_digest_sha256: Option<String>,
    pub counter: u32,
    pub hw_signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxHwPublicKeyFile {
    pub schema: String,
    pub tier: AttestationTier,
    pub key_id: String,
    pub device_id: String,
    pub hw_public_key_sec1_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pcr_digest_sha256: Option<String>,
    #[serde(default)]
    pub min_counter: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedLinuxHwKey {
    pub tier: AttestationTier,
    pub key_id: String,
    pub device_id: String,
    pub hw_public_key_sec1: [u8; 65],
    pub purpose_scopes: Vec<String>,
    pub expected_pcr_digest_sha256: Option<[u8; 32]>,
    pub min_counter: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxHwRotProbeReport {
    pub tpm2_rm_present: bool,
    pub tpm2_raw_present: bool,
    pub tpm2_accessible: bool,
    pub fido2_hid_present: bool,
    pub os: String,
    pub arch: String,
    pub recommended_tier: AttestationTier,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm2_capability_probe: Option<Tpm2CapabilityProbeReport>,
}

fn validate_linux_hw_tier(tier: AttestationTier) -> Result<(), PresignError> {
    match tier {
        AttestationTier::HwTpm2 | AttestationTier::HwFido2 => Ok(()),
        other => Err(PresignError::AttestationPolicyViolation(format!(
            "LinuxHwAttestationVerifier only accepts hw_tpm2 or hw_fido2, got {other}"
        ))),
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

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PresignError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| PresignError::InvalidField("field exceeds u32 length".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn decode_hex_bounded(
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
                });
            }
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => {
                return Err(PresignError::InvalidHex {
                    field,
                    reason: "non-lowercase-hex character",
                });
            }
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn validate_uncompressed_p256_sec1(sec1: &[u8; 65]) -> Result<P256VerifyingKey, PresignError> {
    if sec1[0] != 0x04 {
        return Err(PresignError::InvalidKey(
            "Linux HW P-256 public key must be uncompressed SEC1 (0x04 prefix)".to_owned(),
        ));
    }
    P256VerifyingKey::from_sec1_bytes(sec1).map_err(|e| {
        PresignError::InvalidKey(format!("invalid NIST P-256 hardware verifying key: {e}"))
    })
}

/// Domain-separated canonical binding message signed by a Linux TPM 2.0 or FIDO2/PIV P-256 key.
///
/// Cryptographically binds `tier`, `key_id`, `ed25519_public_key`, `canonical_msg_sha256`,
/// `ed25519_signature`, `device_id`, `hw_public_key_sec1`, `purpose_scopes`, `pcr_digest_sha256`,
/// and `counter` so attestations cannot be replayed across payloads, tiers, keys, devices, or scopes.
#[allow(clippy::too_many_arguments)]
pub fn linux_hw_attestation_binding_message(
    tier: AttestationTier,
    key_id: &str,
    ed25519_public_key: &[u8; 32],
    canonical_msg_sha256: &[u8; 32],
    ed25519_signature: &[u8; 64],
    device_id: &str,
    hw_public_key_sec1: &[u8; 65],
    purpose_scopes: &[String],
    pcr_digest_sha256: Option<&[u8; 32]>,
    counter: u32,
) -> Result<Vec<u8>, PresignError> {
    validate_linux_hw_tier(tier)?;
    validate_key_id(key_id)?;
    validate_key_id(device_id)?;
    validate_canonical_purpose_scopes(purpose_scopes)?;

    let mut out = Vec::with_capacity(
        LINUX_HW_BINDING_DOMAIN_V1.len()
            + 4
            + tier.as_str().len()
            + 4
            + key_id.len()
            + 32
            + 32
            + 64
            + 4
            + device_id.len()
            + 65
            + 4
            + purpose_scopes.len() * 16
            + 33
            + 4,
    );
    out.extend_from_slice(LINUX_HW_BINDING_DOMAIN_V1);
    push_len_prefixed(&mut out, tier.as_str().as_bytes())?;
    push_len_prefixed(&mut out, key_id.as_bytes())?;
    out.extend_from_slice(ed25519_public_key);
    out.extend_from_slice(canonical_msg_sha256);
    out.extend_from_slice(ed25519_signature);
    push_len_prefixed(&mut out, device_id.as_bytes())?;
    out.extend_from_slice(hw_public_key_sec1);
    let scope_len = u32::try_from(purpose_scopes.len())
        .map_err(|_| PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned()))?;
    out.extend_from_slice(&scope_len.to_be_bytes());
    for scope in purpose_scopes {
        push_len_prefixed(&mut out, scope.as_bytes())?;
    }
    match pcr_digest_sha256 {
        Some(digest) => {
            out.push(1);
            out.extend_from_slice(digest);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&counter.to_be_bytes());
    Ok(out)
}

/// Load a pinned Linux hardware root-of-trust public key JSON file (`veil-linux-hw-pubkey-v1`)
/// with symlink/FIFO/size fail-closed protection.
pub fn load_linux_hw_public_key_file(path: &Path) -> Result<PinnedLinuxHwKey, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_LINUX_HW_PUBKEY_FILE_BYTES)?;
    let parsed: LinuxHwPublicKeyFile = serde_json::from_str(&raw)?;
    if parsed.schema != LINUX_HW_PUBLIC_KEY_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported Linux HW public key schema: expected {LINUX_HW_PUBLIC_KEY_SCHEMA_V1}, got {}",
            parsed.schema
        )));
    }
    validate_linux_hw_tier(parsed.tier)?;
    validate_key_id(&parsed.key_id)?;
    validate_key_id(&parsed.device_id)?;
    validate_canonical_purpose_scopes(&parsed.purpose_scopes)?;

    let hw_public_key_sec1 =
        decode_hex_fixed::<65>(&parsed.hw_public_key_sec1_hex, "hw_public_key_sec1_hex")?;
    validate_uncompressed_p256_sec1(&hw_public_key_sec1)?;

    let expected_pcr_digest_sha256 = match parsed.expected_pcr_digest_sha256.as_deref() {
        Some(hex_str) => {
            if parsed.tier != AttestationTier::HwTpm2 {
                return Err(PresignError::AttestationPolicyViolation(
                    "expected_pcr_digest_sha256 is only valid for hw_tpm2".to_owned(),
                ));
            }
            Some(decode_hex_fixed::<32>(
                hex_str,
                "expected_pcr_digest_sha256",
            )?)
        }
        None => None,
    };

    Ok(PinnedLinuxHwKey {
        tier: parsed.tier,
        key_id: parsed.key_id,
        device_id: parsed.device_id,
        hw_public_key_sec1,
        purpose_scopes: parsed.purpose_scopes,
        expected_pcr_digest_sha256,
        min_counter: parsed.min_counter,
    })
}

/// Atomically persist a `LinuxHwPublicKeyFile` after validating all invariants.
pub fn save_linux_hw_public_key_file(
    path: &Path,
    key: &LinuxHwPublicKeyFile,
) -> Result<(), PresignError> {
    if key.schema != LINUX_HW_PUBLIC_KEY_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported Linux HW public key schema: expected {LINUX_HW_PUBLIC_KEY_SCHEMA_V1}, got {}",
            key.schema
        )));
    }
    validate_linux_hw_tier(key.tier)?;
    validate_key_id(&key.key_id)?;
    validate_key_id(&key.device_id)?;
    validate_canonical_purpose_scopes(&key.purpose_scopes)?;
    let sec1 = decode_hex_fixed::<65>(&key.hw_public_key_sec1_hex, "hw_public_key_sec1_hex")?;
    validate_uncompressed_p256_sec1(&sec1)?;
    if let Some(ref pcr) = key.expected_pcr_digest_sha256 {
        if key.tier != AttestationTier::HwTpm2 {
            return Err(PresignError::AttestationPolicyViolation(
                "expected_pcr_digest_sha256 is only valid for hw_tpm2".to_owned(),
            ));
        }
        let _ = decode_hex_fixed::<32>(pcr, "expected_pcr_digest_sha256")?;
    }
    let mut bytes = serde_json::to_vec_pretty(key)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o644)
}

/// Fail-closed hardware attestation verifier for Linux TPM 2.0 (`HwTpm2`) and FIDO2/PIV (`HwFido2`).
#[derive(Debug, Clone)]
pub struct LinuxHwAttestationVerifier {
    pinned_keys: Vec<PinnedLinuxHwKey>,
    required_purpose_scope: Option<String>,
}

impl LinuxHwAttestationVerifier {
    pub fn new(pinned_keys: Vec<PinnedLinuxHwKey>) -> Result<Self, PresignError> {
        Self::with_required_scope(pinned_keys, None)
    }

    pub fn with_required_scope(
        pinned_keys: Vec<PinnedLinuxHwKey>,
        required_purpose_scope: Option<String>,
    ) -> Result<Self, PresignError> {
        if pinned_keys.is_empty() {
            return Err(PresignError::AttestationPolicyViolation(
                "LinuxHwAttestationVerifier requires at least one pinned hardware public key"
                    .to_owned(),
            ));
        }
        if let Some(ref req) = required_purpose_scope {
            validate_purpose_scope(req)?;
        }
        {
            let mut seen_pins: HashSet<(AttestationTier, &str, &str)> =
                HashSet::with_capacity(pinned_keys.len());
            for pinned in &pinned_keys {
                validate_linux_hw_tier(pinned.tier)?;
                validate_key_id(&pinned.key_id)?;
                validate_key_id(&pinned.device_id)?;
                validate_canonical_purpose_scopes(&pinned.purpose_scopes)?;
                validate_uncompressed_p256_sec1(&pinned.hw_public_key_sec1)?;
                if pinned.expected_pcr_digest_sha256.is_some()
                    && pinned.tier != AttestationTier::HwTpm2
                {
                    return Err(PresignError::AttestationPolicyViolation(
                        "expected_pcr_digest_sha256 is only valid for hw_tpm2".to_owned(),
                    ));
                }
                if !seen_pins.insert((
                    pinned.tier,
                    pinned.key_id.as_str(),
                    pinned.device_id.as_str(),
                )) {
                    return Err(PresignError::AttestationPolicyViolation(format!(
                        "duplicate pinned Linux HW key for (tier={}, key_id={}, device_id={})",
                        pinned.tier, pinned.key_id, pinned.device_id
                    )));
                }
            }
        }
        Ok(Self {
            pinned_keys,
            required_purpose_scope,
        })
    }
}

impl HardwareAttestationVerifier for LinuxHwAttestationVerifier {
    fn verify_attestation(
        &self,
        tier: AttestationTier,
        key_id: &str,
        public_key: &[u8; 32],
        canonical_msg_sha256: &[u8; 32],
        ed25519_signature: &[u8; 64],
        attestation_blob: &[u8],
    ) -> Result<(), PresignError> {
        validate_linux_hw_tier(tier)?;

        let blob: LinuxHwAttestationBlobV1 =
            serde_json::from_slice(attestation_blob).map_err(|e| {
                PresignError::AttestationPolicyViolation(format!(
                    "malformed {LINUX_HW_ATTESTATION_SCHEMA_V1} attestation blob: {e}"
                ))
            })?;

        if blob.schema != LINUX_HW_ATTESTATION_SCHEMA_V1 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "unsupported Linux HW attestation schema: expected {LINUX_HW_ATTESTATION_SCHEMA_V1}, got {}",
                blob.schema
            )));
        }
        if blob.tier != tier {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "Linux HW attestation tier mismatch: expected {tier}, got {}",
                blob.tier
            )));
        }
        validate_key_id(&blob.key_id)?;
        validate_key_id(&blob.device_id)?;
        if blob.key_id != key_id {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "Linux HW attestation key_id mismatch: expected {key_id}, got {}",
                blob.key_id
            )));
        }
        validate_canonical_purpose_scopes(&blob.purpose_scopes).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid purpose_scopes in Linux HW attestation blob: {e}"
            ))
        })?;

        let expected_ed_hex = encode_hex(public_key);
        if !ct_eq_slice(
            blob.ed25519_public_key_hex.as_bytes(),
            expected_ed_hex.as_bytes(),
        ) {
            return Err(PresignError::AttestationPolicyViolation(
                "Linux HW attestation ed25519_public_key_hex does not match signer public key"
                    .to_owned(),
            ));
        }

        let hw_pub = decode_hex_fixed::<65>(&blob.hw_public_key_sec1_hex, "hw_public_key_sec1_hex")
            .map_err(|e| {
                PresignError::AttestationPolicyViolation(format!(
                    "invalid hw_public_key_sec1_hex: {e}"
                ))
            })?;
        let verifying_key = validate_uncompressed_p256_sec1(&hw_pub).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid P-256 public key in Linux HW attestation: {e}"
            ))
        })?;

        let blob_pcr: Option<[u8; 32]> = match blob.pcr_digest_sha256.as_deref() {
            Some(hex_str) => {
                if tier != AttestationTier::HwTpm2 {
                    return Err(PresignError::AttestationPolicyViolation(format!(
                        "pcr_digest_sha256 is not permitted for tier {tier}"
                    )));
                }
                Some(
                    decode_hex_fixed::<32>(hex_str, "pcr_digest_sha256").map_err(|e| {
                        PresignError::AttestationPolicyViolation(format!(
                            "invalid pcr_digest_sha256: {e}"
                        ))
                    })?,
                )
            }
            None => None,
        };

        let pinned = self
            .pinned_keys
            .iter()
            .find(|p| {
                p.tier == tier
                    && p.key_id == key_id
                    && p.device_id == blob.device_id
                    && ct_eq_slice(&p.hw_public_key_sec1, &hw_pub)
            })
            .ok_or_else(|| {
                PresignError::AttestationPolicyViolation(
                    "Linux HW public key / device_id / tier is not pinned for this key_id"
                        .to_owned(),
                )
            })?;

        // Enforce pinned scope policy:
        // - Blob cannot claim any scope not authorized on the pinned hardware key.
        // - If pinned key is scoped, blob cannot strip scopes to empty.
        for scope in &blob.purpose_scopes {
            if !pinned.purpose_scopes.iter().any(|allowed| allowed == scope) {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "Linux HW attestation claims unauthorized purpose_scope '{scope}' not pinned for key_id={key_id}"
                )));
            }
        }
        if !pinned.purpose_scopes.is_empty() && blob.purpose_scopes.is_empty() {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "Linux HW attestation stripped purpose_scopes on scoped key_id={key_id}"
            )));
        }
        if let Some(ref req_scope) = self.required_purpose_scope {
            if !blob.purpose_scopes.iter().any(|s| s == req_scope) {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "Linux HW attestation key_id={key_id} scopes={:?} does not allow required_purpose_scope={req_scope}",
                    blob.purpose_scopes
                )));
            }
        }

        if let Some(expected_pcr) = pinned.expected_pcr_digest_sha256 {
            let actual_pcr = blob_pcr.ok_or_else(|| {
                PresignError::AttestationPolicyViolation(
                    "TPM 2.0 attestation missing required pcr_digest_sha256".to_owned(),
                )
            })?;
            if !ct_eq_32(&expected_pcr, &actual_pcr) {
                return Err(PresignError::AttestationPolicyViolation(
                    "TPM 2.0 attestation pcr_digest_sha256 mismatch".to_owned(),
                ));
            }
        }

        if blob.counter == 0 {
            return Err(PresignError::AttestationPolicyViolation(
                "Linux HW attestation monotonic counter must be >= 1 (got 0)".to_owned(),
            ));
        }
        if blob.counter < pinned.min_counter {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "Linux HW attestation monotonic counter rollback: actual={} < required_min={}",
                blob.counter, pinned.min_counter
            )));
        }

        let sig_der = decode_hex_bounded(
            &blob.hw_signature_hex,
            "hw_signature_hex",
            MAX_LINUX_HW_DER_SIG_BYTES,
        )
        .map_err(|e| {
            PresignError::AttestationPolicyViolation(format!("invalid hw_signature_hex: {e}"))
        })?;
        let der_signature = DerSignature::from_bytes(&sig_der).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid DER ECDSA signature in Linux HW attestation: {e}"
            ))
        })?;
        let fixed_sig = P256Signature::try_from(der_signature).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid P-256 ECDSA signature scalars in Linux HW attestation: {e}"
            ))
        })?;
        let normalized_sig = fixed_sig.normalize_s();
        if !ct_eq_slice(
            fixed_sig.to_bytes().as_slice(),
            normalized_sig.to_bytes().as_slice(),
        ) {
            return Err(PresignError::AttestationPolicyViolation(
                "non-canonical high-S P-256 ECDSA signature rejected in Linux HW attestation"
                    .to_owned(),
            ));
        }

        let binding_msg = linux_hw_attestation_binding_message(
            tier,
            key_id,
            public_key,
            canonical_msg_sha256,
            ed25519_signature,
            &blob.device_id,
            &hw_pub,
            &blob.purpose_scopes,
            blob_pcr.as_ref(),
            blob.counter,
        )?;

        verifying_key
            .verify(&binding_msg, &fixed_sig)
            .map_err(|_| {
                PresignError::AttestationPolicyViolation(
                    "Linux HW P-256 ECDSA attestation signature verification failed".to_owned(),
                )
            })?;

        Ok(())
    }
}

fn derive_p256_signing_key(seed: &[u8; 32]) -> Result<P256SigningKey, PresignError> {
    for ctr in 0u8..=255 {
        let mut hasher = Sha256::new();
        hasher.update(b"VEIL_SW_LINUX_HW_P256_V1\0");
        hasher.update(seed);
        hasher.update([ctr]);
        let digest: [u8; 32] = hasher.finalize().into();
        if let Ok(sk) = P256SigningKey::from_bytes(&digest.into()) {
            return Ok(sk);
        }
    }
    Err(PresignError::InvalidKey(
        "failed to derive P-256 signing key from seed".to_owned(),
    ))
}

fn derive_ed25519_signing_key(seed: &[u8; 32]) -> EdSigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"VEIL_SW_LINUX_HW_ED25519_V1\0");
    hasher.update(seed);
    let digest: [u8; 32] = hasher.finalize().into();
    EdSigningKey::from_bytes(&digest)
}

/// Deterministic software reference emulator for Linux TPM 2.0 (`HwTpm2`) and FIDO2/PIV (`HwFido2`)
/// external signers. Implements the exact `ExternalSignerRequest` -> `ExternalSignerResponse`
/// protocol for reproducible unit/E2E tests and integration testing without requiring physical hardware.
pub struct SwLinuxHwSignerEmulator {
    tier: AttestationTier,
    key_id: String,
    device_id: String,
    ed25519_signing_key: EdSigningKey,
    hw_p256_signing_key: P256SigningKey,
    purpose_scopes: Vec<String>,
    pcr_digest_sha256: Option<[u8; 32]>,
    counter: AtomicU32,
}

impl SwLinuxHwSignerEmulator {
    pub fn from_deterministic_seed(
        tier: AttestationTier,
        key_id: impl Into<String>,
        device_id: impl Into<String>,
        seed: [u8; 32],
        purpose_scopes: Vec<String>,
        pcr_digest_sha256: Option<[u8; 32]>,
    ) -> Result<Self, PresignError> {
        let ed_sk = derive_ed25519_signing_key(&seed);
        let p256_sk = derive_p256_signing_key(&seed)?;
        Self::new(
            tier,
            key_id,
            device_id,
            ed_sk,
            p256_sk,
            purpose_scopes,
            pcr_digest_sha256,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tier: AttestationTier,
        key_id: impl Into<String>,
        device_id: impl Into<String>,
        ed25519_signing_key: EdSigningKey,
        hw_p256_signing_key: P256SigningKey,
        purpose_scopes: Vec<String>,
        pcr_digest_sha256: Option<[u8; 32]>,
        initial_counter: u32,
    ) -> Result<Self, PresignError> {
        validate_linux_hw_tier(tier)?;
        let key_id = key_id.into();
        let device_id = device_id.into();
        validate_key_id(&key_id)?;
        validate_key_id(&device_id)?;
        let normalized_scopes = normalize_purpose_scopes(&purpose_scopes)?;
        if pcr_digest_sha256.is_some() && tier != AttestationTier::HwTpm2 {
            return Err(PresignError::AttestationPolicyViolation(
                "pcr_digest_sha256 is only valid for hw_tpm2".to_owned(),
            ));
        }
        Ok(Self {
            tier,
            key_id,
            device_id,
            ed25519_signing_key,
            hw_p256_signing_key,
            purpose_scopes: normalized_scopes,
            pcr_digest_sha256,
            counter: AtomicU32::new(initial_counter),
        })
    }

    pub fn tier(&self) -> AttestationTier {
        self.tier
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn purpose_scopes(&self) -> &[String] {
        &self.purpose_scopes
    }

    pub fn current_counter(&self) -> u32 {
        self.counter.load(Ordering::Acquire)
    }

    pub fn ed25519_public_key_bytes(&self) -> [u8; 32] {
        self.ed25519_signing_key.verifying_key().to_bytes()
    }

    pub fn trusted_ed25519_key(&self) -> TrustedKey {
        TrustedKey {
            key_id: self.key_id.clone(),
            verifying_key: self.ed25519_signing_key.verifying_key(),
        }
    }

    pub fn hw_public_key_sec1(&self) -> [u8; 65] {
        let sec1 = self
            .hw_p256_signing_key
            .verifying_key()
            .to_sec1_point(false);
        sec1.as_bytes()
            .try_into()
            .expect("uncompressed P-256 SEC1 point is always 65 bytes")
    }

    pub fn pinned_hw_key(&self) -> PinnedLinuxHwKey {
        PinnedLinuxHwKey {
            tier: self.tier,
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            hw_public_key_sec1: self.hw_public_key_sec1(),
            purpose_scopes: self.purpose_scopes.clone(),
            expected_pcr_digest_sha256: self.pcr_digest_sha256,
            min_counter: 0,
        }
    }

    pub fn public_key_file(&self) -> LinuxHwPublicKeyFile {
        LinuxHwPublicKeyFile {
            schema: LINUX_HW_PUBLIC_KEY_SCHEMA_V1.to_owned(),
            tier: self.tier,
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            hw_public_key_sec1_hex: encode_hex(&self.hw_public_key_sec1()),
            purpose_scopes: self.purpose_scopes.clone(),
            expected_pcr_digest_sha256: self.pcr_digest_sha256.map(|d| encode_hex(&d)),
            min_counter: 0,
        }
    }

    fn next_counter(&self) -> Result<u32, PresignError> {
        let mut current = self.counter.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(1).ok_or_else(|| {
                PresignError::ExternalSigner("hardware monotonic counter exhausted".to_owned())
            })?;
            match self.counter.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(actual) => current = actual,
            }
        }
    }

    /// Process a raw JSON `ExternalSignerRequest` and emit an attested `ExternalSignerResponse`.
    pub fn handle_raw_request(
        &self,
        raw_req: &[u8],
    ) -> Result<ExternalSignerResponse, PresignError> {
        if raw_req.len() > MAX_SIGNER_RESPONSE_BYTES {
            return Err(PresignError::ExternalSigner(format!(
                "signer request exceeds maximum allowed size of {MAX_SIGNER_RESPONSE_BYTES} bytes"
            )));
        }
        let req: ExternalSignerRequest = serde_json::from_slice(raw_req)?;
        self.handle_request(&req)
    }

    /// Process a parsed `ExternalSignerRequest` and emit an attested `ExternalSignerResponse`.
    pub fn handle_request(
        &self,
        req: &ExternalSignerRequest,
    ) -> Result<ExternalSignerResponse, PresignError> {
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
        if req.key_id != self.key_id {
            return Err(PresignError::ExternalSigner(format!(
                "signer request key_id mismatch: expected {}, got {}",
                self.key_id, req.key_id
            )));
        }

        let canonical_message =
            decode_hex_variable(&req.canonical_message_hex, "canonical_message_hex")?;
        if !canonical_message.starts_with(DOMAIN_PREFIX) {
            return Err(PresignError::ExternalSigner(
                "canonical_message does not start with VEIL_PRESIGN_V1 domain prefix".to_owned(),
            ));
        }

        let expected_sha256 = decode_hex_fixed::<32>(&req.payload_sha256, "payload_sha256")?;
        let actual_sha256 = sha256_bytes(&canonical_message);
        if !ct_eq_32(&expected_sha256, &actual_sha256) {
            return Err(PresignError::ExternalSigner(
                "payload_sha256 does not match canonical_message_hex".to_owned(),
            ));
        }

        let ed_sig = self.ed25519_signing_key.sign(&canonical_message);
        let ed_sig_bytes = ed_sig.to_bytes();
        let ed_pub_bytes = self.ed25519_public_key_bytes();
        let hw_pub_sec1 = self.hw_public_key_sec1();
        let counter = self.next_counter()?;

        let binding_msg = linux_hw_attestation_binding_message(
            self.tier,
            &self.key_id,
            &ed_pub_bytes,
            &actual_sha256,
            &ed_sig_bytes,
            &self.device_id,
            &hw_pub_sec1,
            &self.purpose_scopes,
            self.pcr_digest_sha256.as_ref(),
            counter,
        )?;
        let raw_hw_sig: P256Signature = self.hw_p256_signing_key.sign(&binding_msg);
        let hw_sig: DerSignature = raw_hw_sig.normalize_s().to_der();

        let blob = LinuxHwAttestationBlobV1 {
            schema: LINUX_HW_ATTESTATION_SCHEMA_V1.to_owned(),
            tier: self.tier,
            key_id: self.key_id.clone(),
            device_id: self.device_id.clone(),
            ed25519_public_key_hex: encode_hex(&ed_pub_bytes),
            purpose_scopes: self.purpose_scopes.clone(),
            hw_public_key_sec1_hex: encode_hex(&hw_pub_sec1),
            pcr_digest_sha256: self.pcr_digest_sha256.map(|d| encode_hex(&d)),
            counter,
            hw_signature_hex: encode_hex(hw_sig.as_bytes()),
        };
        let blob_json = serde_json::to_vec(&blob)?;
        let blob_b64 = encode_base64_standard(&blob_json);

        Ok(ExternalSignerResponse {
            schema: SIGNER_RES_SCHEMA_V1.to_owned(),
            algorithm: SIGNER_ALGORITHM_ED25519.to_owned(),
            key_id: self.key_id.clone(),
            public_key_hex: encode_hex(&ed_pub_bytes),
            signature_hex: encode_hex(&ed_sig_bytes),
            attestation_tier: self.tier,
            attestation_blob_b64: Some(blob_b64),
        })
    }
}

#[cfg(target_os = "linux")]
struct ProcessCreds {
    euid: u32,
    egid: u32,
    groups: Vec<u32>,
}

#[cfg(target_os = "linux")]
fn read_linux_process_creds() -> Option<ProcessCreds> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let mut euid = None;
    let mut egid = None;
    let mut groups = Vec::new();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            euid = rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            egid = rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            for tok in rest.split_whitespace() {
                if let Ok(g) = tok.parse::<u32>() {
                    groups.push(g);
                }
            }
        }
    }
    Some(ProcessCreds {
        euid: euid?,
        egid: egid?,
        groups,
    })
}

/// Strictly read-only metadata/stat permission check (NEVER opens/writes any TPM device).
#[cfg(unix)]
fn is_tpm_metadata_rw_accessible(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let mode = meta.permissions().mode();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(creds) = read_linux_process_creds() {
            if creds.euid == 0 {
                return true;
            }
            if meta.uid() == creds.euid {
                return (mode & 0o600) == 0o600;
            }
            if meta.gid() == creds.egid || creds.groups.contains(&meta.gid()) {
                return (mode & 0o060) == 0o060;
            }
            return (mode & 0o006) == 0o006;
        }
    }
    (mode & 0o006) == 0o006
}

#[cfg(not(unix))]
fn is_tpm_metadata_rw_accessible(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn is_valid_device_node(meta: &fs::Metadata, require_char_device: bool) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return false;
    }
    if require_char_device {
        ft.is_char_device()
    } else {
        ft.is_char_device() || ft.is_file()
    }
}

#[cfg(not(unix))]
fn is_valid_device_node(meta: &fs::Metadata, require_char_device: bool) -> bool {
    let ft = meta.file_type();
    if ft.is_symlink() {
        return false;
    }
    !require_char_device && ft.is_file()
}

fn inspect_device_node(path: &Path, require_char_device: bool) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_valid_device_node(&meta, require_char_device) {
        Some(meta)
    } else {
        None
    }
}

fn is_hidraw_name(name: &str) -> bool {
    match name.strip_prefix("hidraw") {
        Some(suffix) => !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn probe_hw_rot_impl(
    dev_dir: &Path,
    os: &str,
    arch: &str,
    require_char_device: bool,
) -> LinuxHwRotProbeReport {
    let tpm_rm_meta = inspect_device_node(&dev_dir.join("tpmrm0"), require_char_device);
    let tpm_raw_meta = inspect_device_node(&dev_dir.join("tpm0"), require_char_device);
    let tpm2_rm_present = tpm_rm_meta.is_some();
    let tpm2_raw_present = tpm_raw_meta.is_some();
    let tpm2_accessible = tpm_rm_meta
        .as_ref()
        .map(is_tpm_metadata_rw_accessible)
        .unwrap_or(false)
        || tpm_raw_meta
            .as_ref()
            .map(is_tpm_metadata_rw_accessible)
            .unwrap_or(false);

    let mut fido2_hid_present = false;
    if let Ok(entries) = fs::read_dir(dev_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            if let Some(name) = file_name.to_str() {
                if is_hidraw_name(name)
                    && inspect_device_node(&entry.path(), require_char_device).is_some()
                {
                    fido2_hid_present = true;
                    break;
                }
            }
        }
    }

    let recommended_tier = if os == "linux" {
        if (tpm2_rm_present || tpm2_raw_present) && tpm2_accessible {
            AttestationTier::HwTpm2
        } else if fido2_hid_present {
            AttestationTier::HwFido2
        } else {
            AttestationTier::SwEd25519
        }
    } else if os == "macos" && arch == "aarch64" {
        AttestationTier::HwSecureEnclave
    } else {
        AttestationTier::SwEd25519
    };

    LinuxHwRotProbeReport {
        tpm2_rm_present,
        tpm2_raw_present,
        tpm2_accessible,
        fido2_hid_present,
        os: os.to_owned(),
        arch: arch.to_owned(),
        recommended_tier,
        mode: PROBE_MODE_READ_ONLY.to_owned(),
        tpm2_capability_probe: None,
    }
}

/// Strictly read-only, non-destructive hardware root-of-trust host probe.
/// Inspects `/dev/tpmrm0`, `/dev/tpm0`, and `/dev/hidraw*` via `symlink_metadata` / `read_dir`
/// only and NEVER opens, reads from, or writes to any physical TPM or HID device.
pub fn probe_linux_hw_rot() -> LinuxHwRotProbeReport {
    probe_hw_rot_impl(
        Path::new("/dev"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        true,
    )
}

/// Strictly read-only hardware root-of-trust host probe enhanced with an optional
/// read-only `TPM2_CC_GetCapability` query on `/dev/tpmrm0` (reporting `evidence_tier` honestly).
pub fn probe_linux_hw_rot_with_tpm2_cap() -> LinuxHwRotProbeReport {
    let mut report = probe_linux_hw_rot();
    let mut cap_probe = ReadOnlyDeviceTpm2Probe::default();
    report.tpm2_capability_probe = Some(cap_probe.probe_capabilities());
    report
}

/// Strictly read-only hardware probe against a caller-specified directory (useful for
/// deterministic verification and container/chroot testing without touching host `/dev`).
pub fn probe_linux_hw_rot_in_dir(dev_dir: &Path, os: &str, arch: &str) -> LinuxHwRotProbeReport {
    probe_hw_rot_impl(dev_dir, os, arch, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonical_signing_bytes;
    use crate::external_signer::{
        decode_base64_strict, validate_external_signer_response_with_verifier,
    };
    use crate::sign::{build_presign_payload, SignRequest};
    use crate::types::{DefenseLayer, SubjectKind};

    fn make_signed_request(key_id: &str, payload_tag: &[u8]) -> (Vec<u8>, ExternalSignerRequest) {
        let req = SignRequest {
            subject_kind: SubjectKind::Policy,
            subject_sha256: sha256_bytes(payload_tag),
            target_layers: vec![DefenseLayer::L1, DefenseLayer::L5],
            host_binding: None,
            monotonic_epoch: 7,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_003_600,
            signer_key_id: key_id.to_owned(),
            cosign_bundle_sha256: None,
        };
        let payload = build_presign_payload(&req).unwrap();
        let canonical = canonical_signing_bytes(&payload).unwrap();
        let ext_req = ExternalSignerRequest {
            schema: SIGNER_REQ_SCHEMA_V1.to_owned(),
            key_id: key_id.to_owned(),
            domain: SIGNER_DOMAIN_V1.to_owned(),
            payload_sha256: encode_hex(&sha256_bytes(&canonical)),
            canonical_message_hex: encode_hex(&canonical),
        };
        (canonical, ext_req)
    }

    #[test]
    fn tpm2_and_fido2_emulator_roundtrip_and_counter_monotonicity() {
        let pcr = sha256_bytes(b"measured-boot-pcr-0-7");
        let tpm_emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-k1",
            "edge-linux-01",
            [0x11; 32],
            vec!["log_ship".to_owned(), "backup".to_owned()],
            Some(pcr),
        )
        .unwrap();
        let fido_emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwFido2,
            "yubikey-fido2-k1",
            "ops-laptop-01",
            [0x22; 32],
            vec!["admin".to_owned()],
            None,
        )
        .unwrap();

        let (canonical_a, req_a) = make_signed_request("linux-tpm2-k1", b"backup-blob-a");
        let res_a = tpm_emu.handle_request(&req_a).unwrap();
        assert_eq!(res_a.attestation_tier, AttestationTier::HwTpm2);
        assert_eq!(tpm_emu.current_counter(), 1);

        let verifier_backup = LinuxHwAttestationVerifier::with_required_scope(
            vec![tpm_emu.pinned_hw_key()],
            Some("backup".to_owned()),
        )
        .unwrap();
        let report = validate_external_signer_response_with_verifier(
            &res_a,
            "linux-tpm2-k1",
            &canonical_a,
            Some(&tpm_emu.trusted_ed25519_key()),
            true,
            Some(&verifier_backup),
        )
        .unwrap();
        assert!(report.signature_verified);
        assert!(report.attestation_verified);
        assert_eq!(report.attestation_tier, AttestationTier::HwTpm2);

        // Second TPM2 signature advances monotonic counter to 2.
        let (canonical_b, req_b) = make_signed_request("linux-tpm2-k1", b"backup-blob-b");
        let res_b = tpm_emu.handle_request(&req_b).unwrap();
        assert_eq!(tpm_emu.current_counter(), 2);
        let mut pinned_min2 = tpm_emu.pinned_hw_key();
        pinned_min2.min_counter = 2;
        let verifier_min2 = LinuxHwAttestationVerifier::new(vec![pinned_min2]).unwrap();
        // Counter 2 passes min_counter=2, counter 1 is rejected!
        assert!(validate_external_signer_response_with_verifier(
            &res_b,
            "linux-tpm2-k1",
            &canonical_b,
            Some(&tpm_emu.trusted_ed25519_key()),
            true,
            Some(&verifier_min2),
        )
        .is_ok());
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &res_a,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&verifier_min2),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // FIDO2 roundtrip passes for required_scope="admin".
        let (canonical_f, req_f) = make_signed_request("yubikey-fido2-k1", b"admin-op");
        let res_f = fido_emu.handle_request(&req_f).unwrap();
        assert_eq!(res_f.attestation_tier, AttestationTier::HwFido2);
        let verifier_admin = LinuxHwAttestationVerifier::with_required_scope(
            vec![fido_emu.pinned_hw_key()],
            Some("admin".to_owned()),
        )
        .unwrap();
        assert!(validate_external_signer_response_with_verifier(
            &res_f,
            "yubikey-fido2-k1",
            &canonical_f,
            Some(&fido_emu.trusted_ed25519_key()),
            true,
            Some(&verifier_admin),
        )
        .is_ok());
    }

    #[test]
    fn rejects_forged_signature_wrong_tier_payload_replay_scope_mismatch_and_tampered_blobs() {
        let pcr = sha256_bytes(b"pcr-expected");
        let tpm_emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-k1",
            "edge-linux-01",
            [0x33; 32],
            vec!["backup".to_owned()],
            Some(pcr),
        )
        .unwrap();
        let (canonical_a, req_a) = make_signed_request("linux-tpm2-k1", b"payload-a");
        let (canonical_b, req_b) = make_signed_request("linux-tpm2-k1", b"payload-b");
        let res_a = tpm_emu.handle_request(&req_a).unwrap();
        let res_b = tpm_emu.handle_request(&req_b).unwrap();

        let verifier = LinuxHwAttestationVerifier::with_required_scope(
            vec![tpm_emu.pinned_hw_key()],
            Some("backup".to_owned()),
        )
        .unwrap();

        // 1. Scope mismatch: backup key MUST NOT verify an admin operation.
        let admin_verifier = LinuxHwAttestationVerifier::with_required_scope(
            vec![tpm_emu.pinned_hw_key()],
            Some("admin".to_owned()),
        )
        .unwrap();
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &res_a,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&admin_verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 2. Payload replay: attach valid attestation blob from payload A onto payload B's response!
        let mut replay_res = res_b.clone();
        replay_res.attestation_blob_b64 = res_a.attestation_blob_b64.clone();
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &replay_res,
                "linux-tpm2-k1",
                &canonical_b,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 3. Wrong tier: claim HwFido2 with HwTpm2 blob.
        let mut wrong_tier_res = res_a.clone();
        wrong_tier_res.attestation_tier = AttestationTier::HwFido2;
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &wrong_tier_res,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 4. Forged P-256 signature (attacker emulator with different seed, same key_id/device_id).
        let attacker_emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-k1",
            "edge-linux-01",
            [0x99; 32],
            vec!["backup".to_owned()],
            Some(pcr),
        )
        .unwrap();
        let attacker_res = attacker_emu.handle_request(&req_a).unwrap();
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &attacker_res,
                "linux-tpm2-k1",
                &canonical_a,
                None,
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 5. Tampered / bit-flipped DER signature inside valid blob.
        let raw_blob =
            decode_base64_strict(res_a.attestation_blob_b64.as_deref().unwrap()).unwrap();
        let mut blob: LinuxHwAttestationBlobV1 = serde_json::from_slice(&raw_blob).unwrap();
        let mut sig_bytes = decode_hex_bounded(
            &blob.hw_signature_hex,
            "hw_signature_hex",
            MAX_LINUX_HW_DER_SIG_BYTES,
        )
        .unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        blob.hw_signature_hex = encode_hex(&sig_bytes);
        let mut tampered_res = res_a.clone();
        tampered_res.attestation_blob_b64 =
            Some(encode_base64_standard(&serde_json::to_vec(&blob).unwrap()));
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &tampered_res,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 6. Truncated blob rejected fail-closed.
        let mut trunc_res = res_a.clone();
        trunc_res.attestation_blob_b64 = Some(encode_base64_standard(&raw_blob[..40]));
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &trunc_res,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 7. PCR mismatch rejected fail-closed.
        let mut wrong_pcr_pinned = tpm_emu.pinned_hw_key();
        wrong_pcr_pinned.expected_pcr_digest_sha256 = Some(sha256_bytes(b"different-pcr"));
        let pcr_verifier = LinuxHwAttestationVerifier::new(vec![wrong_pcr_pinned]).unwrap();
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &res_a,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&pcr_verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 8. HwFido2 with pcr_digest_sha256 rejected on constructor and verifier.
        assert!(SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwFido2,
            "fido-bad-pcr",
            "dev-1",
            [0x44; 32],
            vec!["admin".to_owned()],
            Some(pcr),
        )
        .is_err());

        // 9. HwSecureEnclave tier rejected by LinuxHwAttestationVerifier.
        assert!(matches!(
            verifier.verify_attestation(
                AttestationTier::HwSecureEnclave,
                "linux-tpm2-k1",
                &tpm_emu.ed25519_public_key_bytes(),
                &sha256_bytes(&canonical_a),
                &decode_hex_fixed::<64>(&res_a.signature_hex, "signature_hex").unwrap(),
                &raw_blob,
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 10. Scope stripping on HW blob (even if re-signed by the same P-256 key) rejected against pinned scopes.
        let mut pinned_unscoped_mismatch = tpm_emu.pinned_hw_key();
        pinned_unscoped_mismatch.purpose_scopes = vec!["backup".to_owned()];
        let stripped_emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-k1",
            "edge-linux-01",
            [0x33; 32],
            vec![],
            Some(pcr),
        )
        .unwrap();
        let stripped_res = stripped_emu.handle_request(&req_a).unwrap();
        let strict_pinned_verifier =
            LinuxHwAttestationVerifier::new(vec![pinned_unscoped_mismatch]).unwrap();
        assert!(matches!(
            validate_external_signer_response_with_verifier(
                &stripped_res,
                "linux-tpm2-k1",
                &canonical_a,
                Some(&tpm_emu.trusted_ed25519_key()),
                true,
                Some(&strict_pinned_verifier),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // 11. Public key file save/load roundtrip.
        let dir = tempfile::tempdir().unwrap();
        let pk_path = dir.path().join("tpm2-pub.json");
        save_linux_hw_public_key_file(&pk_path, &tpm_emu.public_key_file()).unwrap();
        let loaded = load_linux_hw_public_key_file(&pk_path).unwrap();
        assert_eq!(loaded, tpm_emu.pinned_hw_key());
    }

    #[test]
    fn read_only_hw_probe_reports_modes_and_never_modifies_devices() {
        let host_probe = probe_linux_hw_rot();
        assert_eq!(host_probe.mode, PROBE_MODE_READ_ONLY);
        assert_eq!(host_probe.os, std::env::consts::OS);
        assert_eq!(host_probe.arch, std::env::consts::ARCH);

        // Synthetic Linux host with world-rw /dev/tpmrm0 -> recommends HwTpm2.
        let dir = tempfile::tempdir().unwrap();
        let tpmrm0 = dir.path().join("tpmrm0");
        fs::write(&tpmrm0, b"sentinel").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tpmrm0, fs::Permissions::from_mode(0o666)).unwrap();
        }
        let rep_tpm = probe_linux_hw_rot_in_dir(dir.path(), "linux", "x86_64");
        assert!(rep_tpm.tpm2_rm_present);
        assert!(!rep_tpm.tpm2_raw_present);
        assert!(rep_tpm.tpm2_accessible);
        assert!(!rep_tpm.fido2_hid_present);
        assert_eq!(rep_tpm.recommended_tier, AttestationTier::HwTpm2);
        assert_eq!(rep_tpm.mode, PROBE_MODE_READ_ONLY);
        // Probe must NEVER mutate sentinel device content.
        assert_eq!(fs::read(&tpmrm0).unwrap(), b"sentinel");

        // Inaccessible TPM (0000) + hidraw0 present -> falls back to HwFido2.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tpmrm0, fs::Permissions::from_mode(0o000)).unwrap();
        }
        fs::write(dir.path().join("hidraw0"), b"").unwrap();
        let rep_fido = probe_linux_hw_rot_in_dir(dir.path(), "linux", "x86_64");
        assert!(rep_fido.tpm2_rm_present);
        assert!(!rep_fido.tpm2_accessible);
        assert!(rep_fido.fido2_hid_present);
        assert_eq!(rep_fido.recommended_tier, AttestationTier::HwFido2);

        // Empty Linux /dev -> SwEd25519; macOS aarch64 -> HwSecureEnclave.
        let empty = tempfile::tempdir().unwrap();
        let rep_empty = probe_linux_hw_rot_in_dir(empty.path(), "linux", "aarch64");
        assert!(!rep_empty.tpm2_rm_present);
        assert!(!rep_empty.tpm2_raw_present);
        assert!(!rep_empty.tpm2_accessible);
        assert!(!rep_empty.fido2_hid_present);
        assert_eq!(rep_empty.recommended_tier, AttestationTier::SwEd25519);

        let rep_mac = probe_linux_hw_rot_in_dir(empty.path(), "macos", "aarch64");
        assert_eq!(rep_mac.recommended_tier, AttestationTier::HwSecureEnclave);

        // Symlinked tpmrm0 is ignored fail-closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = tempfile::tempdir().unwrap();
            let target = sym_dir.path().join("real");
            fs::write(&target, b"").unwrap();
            symlink(&target, sym_dir.path().join("tpmrm0")).unwrap();
            let rep_sym = probe_linux_hw_rot_in_dir(sym_dir.path(), "linux", "x86_64");
            assert!(!rep_sym.tpm2_rm_present);
            assert!(!rep_sym.tpm2_accessible);
        }
    }

    #[test]
    fn rejects_duplicate_pins_zero_counter_high_s_signature_and_symlink_save() {
        let pcr = sha256_bytes(b"pcr-r1-10");
        let emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-r1-10",
            "edge-node-10",
            [0x66; 32],
            vec!["backup".to_owned()],
            Some(pcr),
        )
        .unwrap();

        // 1. Duplicate (tier, key_id, device_id) pins MUST fail closed in constructor.
        let pin1 = emu.pinned_hw_key();
        let mut pin2_diff_pk = pin1.clone();
        let other_emu = SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-r1-10",
            "edge-node-10",
            [0x77; 32],
            vec!["backup".to_owned()],
            Some(pcr),
        )
        .unwrap();
        pin2_diff_pk.hw_public_key_sec1 = other_emu.hw_public_key_sec1();
        assert!(matches!(
            LinuxHwAttestationVerifier::new(vec![pin1.clone(), pin1.clone()]),
            Err(PresignError::AttestationPolicyViolation(_))
        ));
        assert!(matches!(
            LinuxHwAttestationVerifier::with_required_scope(
                vec![pin1.clone(), pin2_diff_pk],
                Some("backup".to_owned()),
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // Distinct device_id or tier with same key_id is permitted.
        let mut pin_other_dev = pin1.clone();
        pin_other_dev.device_id = "edge-node-11".to_owned();
        assert!(LinuxHwAttestationVerifier::new(vec![pin1.clone(), pin_other_dev]).is_ok());

        let verifier =
            LinuxHwAttestationVerifier::with_required_scope(vec![pin1], Some("backup".to_owned()))
                .unwrap();

        // 2. Emulator ALWAYS emits low-S canonical signatures across many payloads.
        for i in 0u8..16 {
            let tag = [b'm', b's', b'g', i];
            let (canonical, req) = make_signed_request("linux-tpm2-r1-10", &tag);
            let res = emu.handle_request(&req).unwrap();
            let raw_blob =
                decode_base64_strict(res.attestation_blob_b64.as_deref().unwrap()).unwrap();
            let blob: LinuxHwAttestationBlobV1 = serde_json::from_slice(&raw_blob).unwrap();
            let sig_der = decode_hex_bounded(
                &blob.hw_signature_hex,
                "hw_signature_hex",
                MAX_LINUX_HW_DER_SIG_BYTES,
            )
            .unwrap();
            let sig = P256Signature::from_der(&sig_der).unwrap();
            assert_eq!(sig, sig.normalize_s(), "emulator must emit low-S signature");
            validate_external_signer_response_with_verifier(
                &res,
                "linux-tpm2-r1-10",
                &canonical,
                Some(&emu.trusted_ed25519_key()),
                true,
                Some(&verifier),
            )
            .unwrap();
        }

        // 3. High-S malleable twin (r, n - s) MUST be rejected fail-closed by LinuxHwAttestationVerifier.
        let (canonical_hi, req_hi) = make_signed_request("linux-tpm2-r1-10", b"high-s-test");
        let res_hi = emu.handle_request(&req_hi).unwrap();
        let raw_blob =
            decode_base64_strict(res_hi.attestation_blob_b64.as_deref().unwrap()).unwrap();
        let mut blob: LinuxHwAttestationBlobV1 = serde_json::from_slice(&raw_blob).unwrap();
        let low_der = decode_hex_bounded(
            &blob.hw_signature_hex,
            "hw_signature_hex",
            MAX_LINUX_HW_DER_SIG_BYTES,
        )
        .unwrap();
        let low_sig = P256Signature::from_der(&low_der).unwrap();
        let (r_scalar, s_scalar) = low_sig.split_scalars();
        let high_s_scalar = -s_scalar;
        let high_s_sig = P256Signature::from_scalars(r_scalar, high_s_scalar).unwrap();
        assert_ne!(high_s_sig, low_sig);
        assert_eq!(high_s_sig.normalize_s(), low_sig);

        // Sanity: raw P256VerifyingKey accepts high-S, proving our verifier enforces low-S itself.
        let binding_msg = linux_hw_attestation_binding_message(
            AttestationTier::HwTpm2,
            "linux-tpm2-r1-10",
            &emu.ed25519_public_key_bytes(),
            &sha256_bytes(&canonical_hi),
            &decode_hex_fixed::<64>(&res_hi.signature_hex, "signature_hex").unwrap(),
            "edge-node-10",
            &emu.hw_public_key_sec1(),
            emu.purpose_scopes(),
            Some(&pcr),
            blob.counter,
        )
        .unwrap();
        let raw_vk = validate_uncompressed_p256_sec1(&emu.hw_public_key_sec1()).unwrap();
        assert!(raw_vk.verify(&binding_msg, &high_s_sig.to_der()).is_ok());

        blob.hw_signature_hex = encode_hex(high_s_sig.to_der().as_bytes());
        let mut high_s_res = res_hi.clone();
        high_s_res.attestation_blob_b64 =
            Some(encode_base64_standard(&serde_json::to_vec(&blob).unwrap()));
        let err = validate_external_signer_response_with_verifier(
            &high_s_res,
            "linux-tpm2-r1-10",
            &canonical_hi,
            Some(&emu.trusted_ed25519_key()),
            true,
            Some(&verifier),
        )
        .unwrap_err();
        match err {
            PresignError::AttestationPolicyViolation(msg) => {
                assert!(msg.contains("high-S"), "unexpected error message: {msg}");
            }
            other => panic!("expected AttestationPolicyViolation for high-S, got {other:?}"),
        }

        // 4. blob.counter == 0 MUST fail closed even when pinned.min_counter == 0 and signature is valid.
        let zero_binding = linux_hw_attestation_binding_message(
            AttestationTier::HwTpm2,
            "linux-tpm2-r1-10",
            &emu.ed25519_public_key_bytes(),
            &sha256_bytes(&canonical_hi),
            &decode_hex_fixed::<64>(&res_hi.signature_hex, "signature_hex").unwrap(),
            "edge-node-10",
            &emu.hw_public_key_sec1(),
            emu.purpose_scopes(),
            Some(&pcr),
            0,
        )
        .unwrap();
        let hw_sk = derive_p256_signing_key(&[0x66; 32]).unwrap();
        let zero_sig: P256Signature = hw_sk.sign(&zero_binding);
        let mut zero_blob = blob.clone();
        zero_blob.counter = 0;
        zero_blob.hw_signature_hex = encode_hex(zero_sig.normalize_s().to_der().as_bytes());
        let mut zero_res = res_hi.clone();
        zero_res.attestation_blob_b64 = Some(encode_base64_standard(
            &serde_json::to_vec(&zero_blob).unwrap(),
        ));
        let err = validate_external_signer_response_with_verifier(
            &zero_res,
            "linux-tpm2-r1-10",
            &canonical_hi,
            Some(&emu.trusted_ed25519_key()),
            true,
            Some(&verifier),
        )
        .unwrap_err();
        match err {
            PresignError::AttestationPolicyViolation(msg) => {
                assert!(msg.contains("counter"), "unexpected error message: {msg}");
            }
            other => panic!("expected AttestationPolicyViolation for counter=0, got {other:?}"),
        }

        // 5. Atomic save rejects symlink target and symlinked parent directory, leaving no temp files.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir = tempfile::tempdir().unwrap();
            let victim = dir.path().join("victim.json");
            fs::write(&victim, b"original-content").unwrap();
            let sym_target = dir.path().join("link-pub.json");
            symlink(&victim, &sym_target).unwrap();
            assert!(matches!(
                save_linux_hw_public_key_file(&sym_target, &emu.public_key_file()),
                Err(PresignError::UnsafeTarget(_))
            ));
            assert_eq!(fs::read(&victim).unwrap(), b"original-content");

            let real_subdir = dir.path().join("real_sub");
            fs::create_dir(&real_subdir).unwrap();
            let sym_parent = dir.path().join("sym_parent");
            symlink(&real_subdir, &sym_parent).unwrap();
            assert!(matches!(
                save_linux_hw_public_key_file(&sym_parent.join("pub.json"), &emu.public_key_file()),
                Err(PresignError::UnsafeTarget(_))
            ));

            let clean_dir = dir.path().join("clean");
            let clean_file = clean_dir.join("hw-pub.json");
            save_linux_hw_public_key_file(&clean_file, &emu.public_key_file()).unwrap();
            let entries: Vec<_> = fs::read_dir(&clean_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0], "hw-pub.json");
        }
    }
}
