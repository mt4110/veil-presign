#![forbid(unsafe_code)]
//! Cross-Device Heterogeneous Hardware Root of Trust (`Lv 63`, `#![forbid(unsafe_code)]`).
//!
//! Unifies Apple Silicon Secure Enclave (`veil-se-attest-v1`), Linux TCG TPM 2.0
//! (`TPMS_ATTEST` Quote + SHA-256 PCR binding), and FIDO2/CTAP2 + NIST PIV assertions
//! under a single root-signed `KeyTrustBundleV2` (`veil-presign.trust-bundle.v2`),
//! enforcing cross-device mutual verification, strict `purpose_scope` isolation,
//! 1-bit PCR tamper rejection, explicit `EvidenceTier` admission, and immediate
//! cross-device Kill-Switch revocation convergence.

use crate::canonical::{canonical_signing_bytes, decode_hex_fixed, sha256_bytes, validate_key_id};
use crate::external_signer::AttestationTier;
use crate::fido2_piv::{
    validate_rp_id, verify_fido2_assertion, verify_piv_assertion, Fido2AssertionV1, PinnedFido2Key,
    PinnedPivKey, PivAssertionV1, PivSlot, SoftwareFido2Authenticator, SoftwarePivReferenceCard,
};
use crate::rotation::{
    validate_canonical_purpose_scopes, validate_purpose_scope,
    verify_envelope_with_trust_bundle_scoped, KeyTrustBundleV1, OfflineSyncPolicy,
    TRUST_BUNDLE_SCHEMA_V2,
};
use crate::se_attestation::{AppleSecureEnclaveVerifier, PinnedSeKey, SeAttestationBlobV1};
use crate::sign::{sign_payload, SignRequest};
use crate::tpm2_protocol::{
    tpm2_quote, validate_uncompressed_p256_sec1, verify_tpm2_quote_attestation_struct,
    EvidenceTier, PcrSelectionSha256, PinnedTpm2AkKey, Tpm2QuoteAttestationFileV1, Tpm2Transport,
};
use crate::types::{PreSignEnvelope, PresignError, TrustedKey, VerifyOptions, VerifyReport};
use crate::HardwareAttestationVerifier;
use ed25519_dalek::SigningKey as EdSigningKey;
use p256::ecdsa::{DerSignature, Signature as P256Signature};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub type KeyTrustBundleV2 = KeyTrustBundleV1;

pub const TPM2_QUOTE_ENVELOPE_BINDING_DOMAIN_V1: &[u8] = b"VEIL_TPM2_QUOTE_ENVELOPE_BINDING_V1\0";
pub const FIDO2_ENVELOPE_BINDING_DOMAIN_V1: &[u8] = b"VEIL_FIDO2_ENVELOPE_BINDING_V1\0";
pub const PIV_ENVELOPE_BINDING_DOMAIN_V1: &[u8] = b"VEIL_PIV_ENVELOPE_BINDING_V1\0";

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

fn decode_hex_der_sig(input: &str) -> Result<Vec<u8>, PresignError> {
    let raw = input.as_bytes();
    if raw.is_empty() || raw.len() % 2 != 0 || raw.len() / 2 > 80 {
        return Err(PresignError::InvalidHex {
            field: "se_signature_der_hex",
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
                    field: "se_signature_der_hex",
                    reason: "non-lowercase-hex character",
                })
            }
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => {
                return Err(PresignError::InvalidHex {
                    field: "se_signature_der_hex",
                    reason: "non-lowercase-hex character",
                })
            }
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Compute the 32-byte `extraData` digest passed into `TPM2_CC_Quote` to cryptographically
/// bind `evidence_tier`, a `PreSignEnvelope` signature, Ed25519 key, TPM2 AK, device_id, and purpose scopes.
#[allow(clippy::too_many_arguments)]
pub fn tpm2_quote_envelope_extra_data(
    evidence_tier: EvidenceTier,
    key_id: &str,
    device_id: &str,
    ed25519_public_key: &[u8; 32],
    canonical_msg_sha256: &[u8; 32],
    ed25519_signature: &[u8; 64],
    ak_public_key_sec1: &[u8; 65],
    purpose_scopes: &[String],
) -> Result<[u8; 32], PresignError> {
    validate_key_id(key_id)?;
    validate_key_id(device_id)?;
    validate_canonical_purpose_scopes(purpose_scopes)?;

    let mut buf = Vec::with_capacity(312);
    buf.extend_from_slice(TPM2_QUOTE_ENVELOPE_BINDING_DOMAIN_V1);
    push_len_prefixed(&mut buf, evidence_tier.as_str().as_bytes())?;
    push_len_prefixed(&mut buf, key_id.as_bytes())?;
    push_len_prefixed(&mut buf, device_id.as_bytes())?;
    buf.extend_from_slice(ed25519_public_key);
    buf.extend_from_slice(canonical_msg_sha256);
    buf.extend_from_slice(ed25519_signature);
    buf.extend_from_slice(ak_public_key_sec1);
    let scope_len = u32::try_from(purpose_scopes.len())
        .map_err(|_| PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned()))?;
    buf.extend_from_slice(&scope_len.to_be_bytes());
    for scope in purpose_scopes {
        push_len_prefixed(&mut buf, scope.as_bytes())?;
    }
    Ok(sha256_bytes(&buf))
}

/// Compute the 32-byte `clientDataHash` signed by a FIDO2/CTAP2 authenticator to bind
/// `evidence_tier`, a `PreSignEnvelope` signature, Ed25519 key, RP ID, device_id, and purpose scopes.
#[allow(clippy::too_many_arguments)]
pub fn fido2_envelope_client_data_hash(
    evidence_tier: EvidenceTier,
    key_id: &str,
    device_id: &str,
    rp_id: &str,
    ed25519_public_key: &[u8; 32],
    canonical_msg_sha256: &[u8; 32],
    ed25519_signature: &[u8; 64],
    hw_public_key_sec1: &[u8; 65],
    purpose_scopes: &[String],
) -> Result<[u8; 32], PresignError> {
    validate_key_id(key_id)?;
    validate_key_id(device_id)?;
    validate_rp_id(rp_id)?;
    validate_canonical_purpose_scopes(purpose_scopes)?;

    let mut buf = Vec::with_capacity(332);
    buf.extend_from_slice(FIDO2_ENVELOPE_BINDING_DOMAIN_V1);
    push_len_prefixed(&mut buf, evidence_tier.as_str().as_bytes())?;
    push_len_prefixed(&mut buf, key_id.as_bytes())?;
    push_len_prefixed(&mut buf, device_id.as_bytes())?;
    push_len_prefixed(&mut buf, rp_id.as_bytes())?;
    buf.extend_from_slice(ed25519_public_key);
    buf.extend_from_slice(canonical_msg_sha256);
    buf.extend_from_slice(ed25519_signature);
    buf.extend_from_slice(hw_public_key_sec1);
    let scope_len = u32::try_from(purpose_scopes.len())
        .map_err(|_| PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned()))?;
    buf.extend_from_slice(&scope_len.to_be_bytes());
    for scope in purpose_scopes {
        push_len_prefixed(&mut buf, scope.as_bytes())?;
    }
    Ok(sha256_bytes(&buf))
}

/// Compute the 32-byte `binding_digest` signed by a NIST PIV slot to bind `evidence_tier`,
/// a `PreSignEnvelope` signature, Ed25519 key, PIV slot, device_id, and purpose scopes.
#[allow(clippy::too_many_arguments)]
pub fn piv_envelope_binding_digest(
    evidence_tier: EvidenceTier,
    slot: PivSlot,
    key_id: &str,
    device_id: &str,
    ed25519_public_key: &[u8; 32],
    canonical_msg_sha256: &[u8; 32],
    ed25519_signature: &[u8; 64],
    hw_public_key_sec1: &[u8; 65],
    purpose_scopes: &[String],
) -> Result<[u8; 32], PresignError> {
    validate_key_id(key_id)?;
    validate_key_id(device_id)?;
    validate_canonical_purpose_scopes(purpose_scopes)?;

    let mut buf = Vec::with_capacity(312);
    buf.extend_from_slice(PIV_ENVELOPE_BINDING_DOMAIN_V1);
    push_len_prefixed(&mut buf, evidence_tier.as_str().as_bytes())?;
    buf.push(slot.as_byte());
    push_len_prefixed(&mut buf, key_id.as_bytes())?;
    push_len_prefixed(&mut buf, device_id.as_bytes())?;
    buf.extend_from_slice(ed25519_public_key);
    buf.extend_from_slice(canonical_msg_sha256);
    buf.extend_from_slice(ed25519_signature);
    buf.extend_from_slice(hw_public_key_sec1);
    let scope_len = u32::try_from(purpose_scopes.len())
        .map_err(|_| PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned()))?;
    buf.extend_from_slice(&scope_len.to_be_bytes());
    for scope in purpose_scopes {
        push_len_prefixed(&mut buf, scope.as_bytes())?;
    }
    Ok(sha256_bytes(&buf))
}

/// Pinned hardware root-of-trust descriptor for a single device in a heterogeneous fleet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeterogeneousDevicePin {
    AppleSecureEnclave {
        device_id: String,
        pinned: PinnedSeKey,
        purpose_scopes: Vec<String>,
        provisioned_evidence_tier: EvidenceTier,
    },
    Tpm2Quote {
        device_id: String,
        key_id: String,
        ak_public_key_sec1: [u8; 65],
        expected_pcr_digest_sha256: [u8; 32],
        expected_pcr_selection: PcrSelectionSha256,
        purpose_scopes: Vec<String>,
        provisioned_evidence_tier: EvidenceTier,
    },
    Fido2 {
        device_id: String,
        pinned: PinnedFido2Key,
        expected_rp_id: String,
        require_uv: bool,
        provisioned_evidence_tier: EvidenceTier,
    },
    Piv {
        device_id: String,
        pinned: PinnedPivKey,
        provisioned_evidence_tier: EvidenceTier,
    },
}

impl HeterogeneousDevicePin {
    pub fn key_id(&self) -> &str {
        match self {
            Self::AppleSecureEnclave { pinned, .. } => &pinned.key_id,
            Self::Tpm2Quote { key_id, .. } => key_id,
            Self::Fido2 { pinned, .. } => &pinned.key_id,
            Self::Piv { pinned, .. } => &pinned.key_id,
        }
    }

    pub fn device_id(&self) -> &str {
        match self {
            Self::AppleSecureEnclave { device_id, .. }
            | Self::Tpm2Quote { device_id, .. }
            | Self::Fido2 { device_id, .. }
            | Self::Piv { device_id, .. } => device_id,
        }
    }

    pub fn purpose_scopes(&self) -> &[String] {
        match self {
            Self::AppleSecureEnclave { purpose_scopes, .. }
            | Self::Tpm2Quote { purpose_scopes, .. } => purpose_scopes,
            Self::Fido2 { pinned, .. } => &pinned.purpose_scopes,
            Self::Piv { pinned, .. } => &pinned.purpose_scopes,
        }
    }

    pub const fn provisioned_evidence_tier(&self) -> EvidenceTier {
        match self {
            Self::AppleSecureEnclave {
                provisioned_evidence_tier,
                ..
            }
            | Self::Tpm2Quote {
                provisioned_evidence_tier,
                ..
            }
            | Self::Fido2 {
                provisioned_evidence_tier,
                ..
            }
            | Self::Piv {
                provisioned_evidence_tier,
                ..
            } => *provisioned_evidence_tier,
        }
    }
}

/// Hardware root-of-trust attestation evidence attached to a `PreSignEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rot_kind", rename_all = "snake_case")]
pub enum HeterogeneousRoTEvidence {
    AppleSecureEnclave {
        evidence_tier: EvidenceTier,
        blob: SeAttestationBlobV1,
    },
    Tpm2Quote {
        attestation: Tpm2QuoteAttestationFileV1,
    },
    Fido2Assertion {
        assertion: Fido2AssertionV1,
    },
    PivAssertion {
        assertion: PivAssertionV1,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeterogeneousVerifyReport {
    pub envelope_report: VerifyReport,
    pub device_id: String,
    pub attestation_tier: AttestationTier,
    pub evidence_tier: EvidenceTier,
    pub verified_purpose_scope: String,
    pub bundle_epoch: u64,
}

/// Cross-Device Heterogeneous RoT verifier combining `KeyTrustBundleV2` admission,
/// `purpose_scope` isolation, Kill-Switch revocation convergence, and protocol-level
/// hardware attestation verification (Apple SE v2 + TCG TPM 2.0 `TPMS_ATTEST` Quote + FIDO2/PIV).
#[derive(Debug, Clone)]
pub struct HeterogeneousTrustVerifier {
    device_pins: Vec<HeterogeneousDevicePin>,
}

impl HeterogeneousTrustVerifier {
    pub fn new(device_pins: Vec<HeterogeneousDevicePin>) -> Result<Self, PresignError> {
        if device_pins.is_empty() {
            return Err(PresignError::AttestationPolicyViolation(
                "HeterogeneousTrustVerifier requires at least one pinned device".to_owned(),
            ));
        }
        let mut seen_keys = HashSet::with_capacity(device_pins.len());
        for pin in &device_pins {
            validate_key_id(pin.key_id())?;
            validate_key_id(pin.device_id())?;
            if pin.purpose_scopes().is_empty() {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "heterogeneous device pin key_id={} must declare non-empty canonical purpose_scopes",
                    pin.key_id()
                )));
            }
            validate_canonical_purpose_scopes(pin.purpose_scopes())?;
            if !seen_keys.insert(pin.key_id().to_owned()) {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "duplicate heterogeneous device pin for key_id={}",
                    pin.key_id()
                )));
            }
            match pin {
                HeterogeneousDevicePin::AppleSecureEnclave { pinned, .. } => {
                    validate_uncompressed_p256_sec1(&pinned.se_public_key_x963)?;
                }
                HeterogeneousDevicePin::Tpm2Quote {
                    ak_public_key_sec1,
                    expected_pcr_selection,
                    ..
                } => {
                    let _ = PcrSelectionSha256::from_mask(expected_pcr_selection.mask())?;
                    validate_uncompressed_p256_sec1(ak_public_key_sec1)?;
                }
                HeterogeneousDevicePin::Fido2 {
                    pinned,
                    expected_rp_id,
                    provisioned_evidence_tier,
                    ..
                } => {
                    if pinned.device_id != pin.device_id() {
                        return Err(PresignError::AttestationPolicyViolation(
                            "FIDO2 pin device_id mismatch".to_owned(),
                        ));
                    }
                    if pinned.provisioned_evidence_tier != *provisioned_evidence_tier {
                        return Err(PresignError::AttestationPolicyViolation(
                            "FIDO2 pin provisioned_evidence_tier mismatch".to_owned(),
                        ));
                    }
                    validate_rp_id(expected_rp_id)?;
                    validate_uncompressed_p256_sec1(&pinned.public_key_sec1)?;
                }
                HeterogeneousDevicePin::Piv {
                    pinned,
                    provisioned_evidence_tier,
                    ..
                } => {
                    if pinned.device_id != pin.device_id() {
                        return Err(PresignError::AttestationPolicyViolation(
                            "PIV pin device_id mismatch".to_owned(),
                        ));
                    }
                    if pinned.provisioned_evidence_tier != *provisioned_evidence_tier {
                        return Err(PresignError::AttestationPolicyViolation(
                            "PIV pin provisioned_evidence_tier mismatch".to_owned(),
                        ));
                    }
                    validate_uncompressed_p256_sec1(&pinned.public_key_sec1)?;
                }
            }
        }
        Ok(Self { device_pins })
    }

    fn require_provisioned_evidence_tier(
        pin: &HeterogeneousDevicePin,
        actual: EvidenceTier,
    ) -> Result<(), PresignError> {
        let expected = pin.provisioned_evidence_tier();
        if actual != expected {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "evidence_tier {actual} does not match pinned provisioned_evidence_tier {expected} for key_id={}",
                pin.key_id()
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope(
        &self,
        bundle: &KeyTrustBundleV2,
        authority_keys: &[TrustedKey],
        min_bundle_epoch: u64,
        envelope: &PreSignEnvelope,
        evidence: &HeterogeneousRoTEvidence,
        subject_sha256: &[u8; 32],
        base_options: &VerifyOptions,
        offline_sync: Option<&OfflineSyncPolicy>,
        required_purpose_scope: &str,
    ) -> Result<HeterogeneousVerifyReport, PresignError> {
        validate_purpose_scope(required_purpose_scope)?;
        if bundle.schema_version != TRUST_BUNDLE_SCHEMA_V2 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "HeterogeneousTrustVerifier requires schema {TRUST_BUNDLE_SCHEMA_V2}, got {}",
                bundle.schema_version
            )));
        }

        // 1. Verify root-signed KeyTrustBundleV2, revocation Kill-Switch, offline sync,
        //    purpose_scope admission, and Ed25519 envelope signature.
        let envelope_report = verify_envelope_with_trust_bundle_scoped(
            bundle,
            authority_keys,
            min_bundle_epoch,
            envelope,
            subject_sha256,
            base_options,
            offline_sync,
            Some(required_purpose_scope),
        )?;

        let managed = bundle
            .active_keys
            .iter()
            .find(|k| k.key_id == envelope.signer_key_id)
            .ok_or_else(|| PresignError::UntrustedSigner(envelope.signer_key_id.clone()))?;

        let pin = self
            .device_pins
            .iter()
            .find(|p| p.key_id() == managed.key_id)
            .ok_or_else(|| {
                PresignError::AttestationPolicyViolation(format!(
                    "no heterogeneous hardware RoT pin registered for key_id={}",
                    managed.key_id
                ))
            })?;

        if pin.device_id() != managed.device_id {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "device_id mismatch between KeyTrustBundleV2 ({}) and hardware pin ({})",
                managed.device_id,
                pin.device_id()
            )));
        }

        // Pin-level scope enforcement: bundle cannot grant scopes outside the hardware pin.
        for bundle_scope in &managed.purpose_scopes {
            if !pin.purpose_scopes().iter().any(|s| s == bundle_scope) {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "KeyTrustBundleV2 grants scope '{bundle_scope}' not authorized by hardware pin for key_id={}",
                    managed.key_id
                )));
            }
        }
        if !pin
            .purpose_scopes()
            .iter()
            .any(|s| s == required_purpose_scope)
        {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "hardware pin for key_id={} does not allow required_purpose_scope={required_purpose_scope}",
                managed.key_id
            )));
        }

        let ed_pub = decode_hex_fixed::<32>(&managed.public_key_hex, "public_key_hex")?;
        let ed_sig = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex")?;
        let canonical_msg = canonical_signing_bytes(&envelope.payload())?;
        let canonical_msg_sha256 = sha256_bytes(&canonical_msg);

        // 2. Verify protocol-specific hardware attestation evidence against the matched pin.
        let (attestation_tier, evidence_tier) = match (pin, evidence) {
            (
                HeterogeneousDevicePin::AppleSecureEnclave { pinned, .. },
                HeterogeneousRoTEvidence::AppleSecureEnclave {
                    evidence_tier,
                    blob,
                },
            ) => {
                Self::require_provisioned_evidence_tier(pin, *evidence_tier)?;
                // Enforce canonical low-S on Apple SE DER signature as well.
                let sig_der = decode_hex_der_sig(&blob.se_signature_der_hex).map_err(|e| {
                    PresignError::AttestationPolicyViolation(format!(
                        "invalid se_signature_der_hex: {e}"
                    ))
                })?;
                let der = DerSignature::from_bytes(&sig_der).map_err(|e| {
                    PresignError::AttestationPolicyViolation(format!(
                        "invalid DER ECDSA signature in SE attestation: {e}"
                    ))
                })?;
                let fixed_sig = P256Signature::try_from(der).map_err(|e| {
                    PresignError::AttestationPolicyViolation(format!(
                        "invalid P-256 signature scalars in SE attestation: {e}"
                    ))
                })?;
                if !ct_eq_slice(
                    fixed_sig.to_bytes().as_slice(),
                    fixed_sig.normalize_s().to_bytes().as_slice(),
                ) {
                    return Err(PresignError::AttestationPolicyViolation(
                        "non-canonical high-S P-256 ECDSA signature rejected in SE attestation"
                            .to_owned(),
                    ));
                }

                let se_verifier = AppleSecureEnclaveVerifier::new(vec![pinned.clone()])?;
                let raw_blob = serde_json::to_vec(blob)?;
                se_verifier.verify_attestation(
                    AttestationTier::HwSecureEnclave,
                    &managed.key_id,
                    &ed_pub,
                    &canonical_msg_sha256,
                    &ed_sig,
                    &raw_blob,
                )?;
                (AttestationTier::HwSecureEnclave, *evidence_tier)
            }
            (
                HeterogeneousDevicePin::Tpm2Quote {
                    device_id,
                    key_id,
                    ak_public_key_sec1,
                    expected_pcr_digest_sha256,
                    expected_pcr_selection,
                    provisioned_evidence_tier,
                    ..
                },
                HeterogeneousRoTEvidence::Tpm2Quote { attestation },
            ) => {
                Self::require_provisioned_evidence_tier(pin, attestation.evidence_tier)?;
                let expected_extra = tpm2_quote_envelope_extra_data(
                    attestation.evidence_tier,
                    key_id,
                    device_id,
                    &ed_pub,
                    &canonical_msg_sha256,
                    &ed_sig,
                    ak_public_key_sec1,
                    &managed.purpose_scopes,
                )?;
                let pinned_ak = PinnedTpm2AkKey {
                    key_id: key_id.clone(),
                    device_id: device_id.clone(),
                    ak_public_key_sec1: *ak_public_key_sec1,
                    expected_pcr_digest_sha256: Some(*expected_pcr_digest_sha256),
                    provisioned_evidence_tier: *provisioned_evidence_tier,
                };
                let quote_rep = verify_tpm2_quote_attestation_struct(
                    attestation,
                    &pinned_ak,
                    &expected_extra,
                    expected_pcr_digest_sha256,
                    *expected_pcr_selection,
                )?;
                (AttestationTier::HwTpm2, quote_rep.evidence_tier)
            }
            (
                HeterogeneousDevicePin::Fido2 {
                    device_id,
                    pinned,
                    expected_rp_id,
                    require_uv,
                    ..
                },
                HeterogeneousRoTEvidence::Fido2Assertion { assertion },
            ) => {
                Self::require_provisioned_evidence_tier(pin, assertion.evidence_tier)?;
                if assertion.purpose_scopes != managed.purpose_scopes {
                    return Err(PresignError::AttestationPolicyViolation(format!(
                        "FIDO2 assertion purpose_scopes {:?} do not match KeyTrustBundleV2 managed purpose_scopes {:?} for key_id={}",
                        assertion.purpose_scopes, managed.purpose_scopes, managed.key_id
                    )));
                }
                let expected_client_hash = fido2_envelope_client_data_hash(
                    assertion.evidence_tier,
                    &pinned.key_id,
                    device_id,
                    expected_rp_id,
                    &ed_pub,
                    &canonical_msg_sha256,
                    &ed_sig,
                    &pinned.public_key_sec1,
                    &managed.purpose_scopes,
                )?;
                let fido_rep = verify_fido2_assertion(
                    assertion,
                    pinned,
                    expected_rp_id,
                    &expected_client_hash,
                    *require_uv,
                )?;
                (AttestationTier::HwFido2, fido_rep.evidence_tier)
            }
            (
                HeterogeneousDevicePin::Piv {
                    device_id, pinned, ..
                },
                HeterogeneousRoTEvidence::PivAssertion { assertion },
            ) => {
                Self::require_provisioned_evidence_tier(pin, assertion.evidence_tier)?;
                if assertion.purpose_scopes != managed.purpose_scopes {
                    return Err(PresignError::AttestationPolicyViolation(format!(
                        "PIV assertion purpose_scopes {:?} do not match KeyTrustBundleV2 managed purpose_scopes {:?} for key_id={}",
                        assertion.purpose_scopes, managed.purpose_scopes, managed.key_id
                    )));
                }
                let expected_binding = piv_envelope_binding_digest(
                    assertion.evidence_tier,
                    pinned.slot,
                    &pinned.key_id,
                    device_id,
                    &ed_pub,
                    &canonical_msg_sha256,
                    &ed_sig,
                    &pinned.public_key_sec1,
                    &managed.purpose_scopes,
                )?;
                let piv_rep = verify_piv_assertion(assertion, pinned, &expected_binding)?;
                (AttestationTier::HwFido2, piv_rep.evidence_tier)
            }
            _ => {
                return Err(PresignError::AttestationPolicyViolation(format!(
                    "hardware RoT evidence protocol mismatch for pinned key_id={}",
                    managed.key_id
                )))
            }
        };

        Ok(HeterogeneousVerifyReport {
            envelope_report,
            device_id: managed.device_id.clone(),
            attestation_tier,
            evidence_tier,
            verified_purpose_scope: required_purpose_scope.to_owned(),
            bundle_epoch: bundle.bundle_epoch,
        })
    }
}

// ============================================================================
// Envelope + Heterogeneous Hardware Evidence Signing Helpers
// ============================================================================

/// Sign a `PreSignEnvelope` and bind an authentic TCG `TPM2_CC_Quote` (`TPMS_ATTEST`)
/// over any `Tpm2Transport` (e.g., `SocketTpm2Transport` or `SoftwareTpm2ReferenceDevice`).
#[allow(clippy::too_many_arguments)]
pub fn sign_envelope_with_tpm2_quote(
    request: &SignRequest,
    ed25519_signing_key: &EdSigningKey,
    device_id: &str,
    purpose_scopes: &[String],
    transport: &mut dyn Tpm2Transport,
    sign_handle: u32,
    ak_public_key_sec1: &[u8; 65],
    pcr_selection: PcrSelectionSha256,
) -> Result<(PreSignEnvelope, HeterogeneousRoTEvidence), PresignError> {
    let envelope = sign_payload(request, ed25519_signing_key)?;
    let ed_pub = ed25519_signing_key.verifying_key().to_bytes();
    let ed_sig = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex")?;
    let canonical_msg = canonical_signing_bytes(&envelope.payload())?;
    let canonical_msg_sha256 = sha256_bytes(&canonical_msg);

    let transport_tier = transport.evidence_tier();
    let extra_data = tpm2_quote_envelope_extra_data(
        transport_tier,
        &request.signer_key_id,
        device_id,
        &ed_pub,
        &canonical_msg_sha256,
        &ed_sig,
        ak_public_key_sec1,
        purpose_scopes,
    )?;

    let (tier, quote_resp) = tpm2_quote(transport, sign_handle, &extra_data, pcr_selection)?;
    if tier != transport_tier {
        return Err(PresignError::AttestationPolicyViolation(
            "TPM2 transport evidence_tier changed during quote".to_owned(),
        ));
    }
    let attestation = quote_resp.to_attestation_file(
        tier,
        Some(request.signer_key_id.clone()),
        Some(device_id.to_owned()),
    );
    Ok((
        envelope,
        HeterogeneousRoTEvidence::Tpm2Quote { attestation },
    ))
}

/// Sign a `PreSignEnvelope` and bind a CTAP2/FIDO2 hardware assertion (`authenticatorData || clientDataHash`).
pub fn sign_envelope_with_fido2_assertion(
    request: &SignRequest,
    ed25519_signing_key: &EdSigningKey,
    fido2_auth: &SoftwareFido2Authenticator,
    user_verified: bool,
) -> Result<(PreSignEnvelope, HeterogeneousRoTEvidence), PresignError> {
    let envelope = sign_payload(request, ed25519_signing_key)?;
    let ed_pub = ed25519_signing_key.verifying_key().to_bytes();
    let ed_sig = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex")?;
    let canonical_msg = canonical_signing_bytes(&envelope.payload())?;
    let canonical_msg_sha256 = sha256_bytes(&canonical_msg);

    let client_hash = fido2_envelope_client_data_hash(
        fido2_auth.evidence_tier(),
        &request.signer_key_id,
        fido2_auth.device_id(),
        fido2_auth.rp_id(),
        &ed_pub,
        &canonical_msg_sha256,
        &ed_sig,
        &fido2_auth.public_key_sec1(),
        fido2_auth.purpose_scopes(),
    )?;
    let assertion = fido2_auth.sign_assertion(&client_hash, user_verified)?;
    Ok((
        envelope,
        HeterogeneousRoTEvidence::Fido2Assertion { assertion },
    ))
}

/// Sign a `PreSignEnvelope` and bind a NIST PIV slot hardware assertion (`0x9a`/`0x9c`/`0x9d`).
pub fn sign_envelope_with_piv_assertion(
    request: &SignRequest,
    ed25519_signing_key: &EdSigningKey,
    piv_card: &SoftwarePivReferenceCard,
) -> Result<(PreSignEnvelope, HeterogeneousRoTEvidence), PresignError> {
    let envelope = sign_payload(request, ed25519_signing_key)?;
    let ed_pub = ed25519_signing_key.verifying_key().to_bytes();
    let ed_sig = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex")?;
    let canonical_msg = canonical_signing_bytes(&envelope.payload())?;
    let canonical_msg_sha256 = sha256_bytes(&canonical_msg);

    let binding_digest = piv_envelope_binding_digest(
        piv_card.evidence_tier(),
        piv_card.slot(),
        &request.signer_key_id,
        piv_card.device_id(),
        &ed_pub,
        &canonical_msg_sha256,
        &ed_sig,
        &piv_card.public_key_sec1(),
        piv_card.purpose_scopes(),
    )?;
    let assertion = piv_card.sign_assertion(&binding_digest)?;
    Ok((
        envelope,
        HeterogeneousRoTEvidence::PivAssertion { assertion },
    ))
}
