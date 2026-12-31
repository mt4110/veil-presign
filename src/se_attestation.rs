//! Apple Secure Enclave hardware attestation verifier (`veil-se-attest-v1`, Lv 32).
//!
//! Cryptographically verifies P-256 ECDSA hardware attestation blobs produced by a
//! non-extractable Apple Secure Enclave key (`com.apple.setoken`, `extr == false`),
//! binding `key_id`, `ed25519_public_key`, and a pinned Secure Enclave P-256 public key.
//! Pure Rust (`#![forbid(unsafe_code)]`) and cross-platform so Linux verifiers can
//! authenticate macOS Apple Silicon Secure Enclave attestations offline.

use crate::canonical::{decode_hex_fixed, encode_hex, validate_key_id};
use crate::external_signer::{AttestationTier, HardwareAttestationVerifier};
use crate::rotation::read_bounded_regular_string;
use crate::types::PresignError;
use p256::ecdsa::{
    signature::Verifier, DerSignature, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const SE_ATTESTATION_SCHEMA_V1: &str = "veil-se-attest-v1";
pub const SE_PUBLIC_KEY_SCHEMA_V1: &str = "veil-se-pubkey-v1";
pub const APPLE_SE_TOKEN_ID: &str = "com.apple.setoken";
pub const SE_BINDING_DOMAIN_V1: &[u8] = b"VEIL_SE_ATTEST_V2\0";
pub const MAX_SE_PUBKEY_FILE_BYTES: usize = 8 * 1024;
pub const MAX_SE_DER_SIG_BYTES: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SePublicKeyFile {
    pub schema: String,
    pub key_id: String,
    pub token_id: String,
    pub se_public_key_x963_hex: String,
    pub se_key_label_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeAttestationBlobV1 {
    pub schema: String,
    pub token_id: String,
    pub key_id: String,
    pub ed25519_public_key_hex: String,
    pub se_public_key_x963_hex: String,
    pub se_key_label_hex: String,
    pub se_signature_der_hex: String,
    pub extractable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedSeKey {
    pub key_id: String,
    pub se_public_key_x963: [u8; 65],
    pub se_key_label: [u8; 20],
}

/// Canonical domain-separated message signed live by the non-extractable Apple Secure Enclave
/// P-256 key on every signing request. Cryptographically binds `token_id`, `key_id`,
/// `ed25519_public_key`, `se_public_key_x963`, `se_key_label`, `canonical_msg_sha256`, and
/// `ed25519_signature` so attestations cannot be replayed across payloads or keys.
pub fn se_attestation_binding_message(
    key_id: &str,
    ed25519_public_key: &[u8; 32],
    se_public_key_x963: &[u8; 65],
    se_key_label: &[u8; 20],
    canonical_msg_sha256: &[u8; 32],
    ed25519_signature: &[u8; 64],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SE_BINDING_DOMAIN_V1.len()
            + 4
            + APPLE_SE_TOKEN_ID.len()
            + 4
            + key_id.len()
            + 32
            + 65
            + 20
            + 32
            + 64,
    );
    out.extend_from_slice(SE_BINDING_DOMAIN_V1);
    out.extend_from_slice(&(APPLE_SE_TOKEN_ID.len() as u32).to_le_bytes());
    out.extend_from_slice(APPLE_SE_TOKEN_ID.as_bytes());
    out.extend_from_slice(&(key_id.len() as u32).to_le_bytes());
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(ed25519_public_key);
    out.extend_from_slice(se_public_key_x963);
    out.extend_from_slice(se_key_label);
    out.extend_from_slice(canonical_msg_sha256);
    out.extend_from_slice(ed25519_signature);
    out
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

pub fn load_se_public_key_file(path: &Path) -> Result<PinnedSeKey, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_SE_PUBKEY_FILE_BYTES as u64)?;
    let parsed: SePublicKeyFile = serde_json::from_str(&raw)?;
    if parsed.schema != SE_PUBLIC_KEY_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported SE public key schema: expected {SE_PUBLIC_KEY_SCHEMA_V1}, got {}",
            parsed.schema
        )));
    }
    if parsed.token_id != APPLE_SE_TOKEN_ID {
        return Err(PresignError::AttestationPolicyViolation(format!(
            "untrusted SE token_id: expected {APPLE_SE_TOKEN_ID}, got {}",
            parsed.token_id
        )));
    }
    validate_key_id(&parsed.key_id)?;
    let se_public_key_x963 =
        decode_hex_fixed::<65>(&parsed.se_public_key_x963_hex, "se_public_key_x963_hex")?;
    if se_public_key_x963[0] != 0x04 {
        return Err(PresignError::InvalidKey(
            "SE P-256 public key must be uncompressed X9.63 (0x04 prefix)".to_string(),
        ));
    }
    // Validate the point lies on NIST P-256.
    P256VerifyingKey::from_sec1_bytes(&se_public_key_x963).map_err(|e| {
        PresignError::InvalidKey(format!("invalid NIST P-256 SE verifying key: {e}"))
    })?;
    let se_key_label = decode_hex_fixed::<20>(&parsed.se_key_label_hex, "se_key_label_hex")?;
    Ok(PinnedSeKey {
        key_id: parsed.key_id,
        se_public_key_x963,
        se_key_label,
    })
}

/// Fail-closed hardware attestation verifier for Apple Silicon Secure Enclave keys.
#[derive(Debug, Clone)]
pub struct AppleSecureEnclaveVerifier {
    pinned_keys: Vec<PinnedSeKey>,
}

impl AppleSecureEnclaveVerifier {
    pub fn new(pinned_keys: Vec<PinnedSeKey>) -> Result<Self, PresignError> {
        if pinned_keys.is_empty() {
            return Err(PresignError::AttestationPolicyViolation(
                "AppleSecureEnclaveVerifier requires at least one pinned SE public key".to_string(),
            ));
        }
        Ok(Self { pinned_keys })
    }
}

impl HardwareAttestationVerifier for AppleSecureEnclaveVerifier {
    fn verify_attestation(
        &self,
        tier: AttestationTier,
        key_id: &str,
        public_key: &[u8; 32],
        canonical_msg_sha256: &[u8; 32],
        ed25519_signature: &[u8; 64],
        attestation_blob: &[u8],
    ) -> Result<(), PresignError> {
        if tier != AttestationTier::HwSecureEnclave {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "AppleSecureEnclaveVerifier only accepts hw_secure_enclave, got {tier}"
            )));
        }

        let blob: SeAttestationBlobV1 = serde_json::from_slice(attestation_blob).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "malformed veil-se-attest-v1 attestation blob: {e}"
            ))
        })?;

        if blob.schema != SE_ATTESTATION_SCHEMA_V1 {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "unsupported SE attestation schema: expected {SE_ATTESTATION_SCHEMA_V1}, got {}",
                blob.schema
            )));
        }
        if blob.token_id != APPLE_SE_TOKEN_ID {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "SE attestation token_id must be {APPLE_SE_TOKEN_ID}, got {}",
                blob.token_id
            )));
        }
        if blob.extractable {
            return Err(PresignError::AttestationPolicyViolation(
                "refusing extractable key claiming hw_secure_enclave attestation".to_string(),
            ));
        }
        if blob.key_id != key_id {
            return Err(PresignError::AttestationPolicyViolation(format!(
                "SE attestation key_id mismatch: expected {key_id}, got {}",
                blob.key_id
            )));
        }

        let expected_ed_hex = encode_hex(public_key);
        if !ct_eq_slice(
            blob.ed25519_public_key_hex.as_bytes(),
            expected_ed_hex.as_bytes(),
        ) {
            return Err(PresignError::AttestationPolicyViolation(
                "SE attestation ed25519_public_key_hex does not match signer public key"
                    .to_string(),
            ));
        }

        let se_pub =
            decode_hex_fixed::<65>(&blob.se_public_key_x963_hex, "se_public_key_x963_hex")?;
        let se_label = decode_hex_fixed::<20>(&blob.se_key_label_hex, "se_key_label_hex")?;

        let pinned_match = self.pinned_keys.iter().any(|pinned| {
            pinned.key_id == key_id
                && ct_eq_slice(&pinned.se_public_key_x963, &se_pub)
                && ct_eq_slice(&pinned.se_key_label, &se_label)
        });
        if !pinned_match {
            return Err(PresignError::AttestationPolicyViolation(
                "SE public key / key_label is not pinned for this key_id".to_string(),
            ));
        }

        let verifying_key = P256VerifyingKey::from_sec1_bytes(&se_pub).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid P-256 public key in SE attestation: {e}"
            ))
        })?;

        let sig_der = decode_hex_bounded(
            &blob.se_signature_der_hex,
            "se_signature_der_hex",
            MAX_SE_DER_SIG_BYTES,
        )?;
        let signature = DerSignature::from_bytes(&sig_der).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid DER ECDSA signature in SE attestation: {e}"
            ))
        })?;
        let fixed_sig = P256Signature::try_from(signature).map_err(|e| {
            PresignError::AttestationPolicyViolation(format!(
                "invalid P-256 ECDSA signature scalars in SE attestation: {e}"
            ))
        })?;
        let normalized = fixed_sig.normalize_s();
        if !ct_eq_slice(
            fixed_sig.to_bytes().as_slice(),
            normalized.to_bytes().as_slice(),
        ) {
            return Err(PresignError::AttestationPolicyViolation(
                "non-canonical high-S P-256 ECDSA signature rejected in SE attestation".to_string(),
            ));
        }

        let binding_msg = se_attestation_binding_message(
            key_id,
            public_key,
            &se_pub,
            &se_label,
            canonical_msg_sha256,
            ed25519_signature,
        );
        verifying_key
            .verify(&binding_msg, &fixed_sig)
            .map_err(|_| {
                PresignError::AttestationPolicyViolation(
                    "Apple Secure Enclave P-256 ECDSA attestation signature verification failed"
                        .to_string(),
                )
            })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey as P256SigningKey};

    fn make_test_se_blob(
        signing_key: &P256SigningKey,
        key_id: &str,
        ed25519_pub: &[u8; 32],
        payload_sha256: &[u8; 32],
        ed25519_sig: &[u8; 64],
    ) -> (PinnedSeKey, SeAttestationBlobV1) {
        let vk = signing_key.verifying_key();
        let sec1 = vk.to_sec1_point(false);
        let se_pub: [u8; 65] = sec1.as_bytes().try_into().expect("65-byte uncompressed");
        let se_label = [0xabu8; 20];
        let msg = se_attestation_binding_message(
            key_id,
            ed25519_pub,
            &se_pub,
            &se_label,
            payload_sha256,
            ed25519_sig,
        );
        let raw_sig: P256Signature = signing_key.sign(&msg);
        let sig: DerSignature = raw_sig.normalize_s().to_der();
        let pinned = PinnedSeKey {
            key_id: key_id.to_string(),
            se_public_key_x963: se_pub,
            se_key_label: se_label,
        };
        let blob = SeAttestationBlobV1 {
            schema: SE_ATTESTATION_SCHEMA_V1.to_string(),
            token_id: APPLE_SE_TOKEN_ID.to_string(),
            key_id: key_id.to_string(),
            ed25519_public_key_hex: encode_hex(ed25519_pub),
            se_public_key_x963_hex: encode_hex(&se_pub),
            se_key_label_hex: encode_hex(&se_label),
            se_signature_der_hex: encode_hex(sig.as_bytes()),
            extractable: false,
            device_model: Some("Mac16,11".to_string()),
        };
        (pinned, blob)
    }

    #[test]
    fn verifies_valid_p256_se_attestation_and_rejects_forgeries_and_replays() {
        let mut seed = [0u8; 32];
        seed[0] = 0x42;
        seed[31] = 0x19;
        let sk = P256SigningKey::from_bytes(&seed.into()).unwrap();
        let ed_pub = [0x77u8; 32];
        let payload_sha_a = [0x11u8; 32];
        let payload_sha_b = [0x22u8; 32];
        let ed_sig_a = [0x33u8; 64];
        let ed_sig_b = [0x44u8; 64];
        let (pinned, blob) =
            make_test_se_blob(&sk, "mac-mini-se-1", &ed_pub, &payload_sha_a, &ed_sig_a);
        let verifier = AppleSecureEnclaveVerifier::new(vec![pinned]).unwrap();
        let raw = serde_json::to_vec(&blob).unwrap();

        verifier
            .verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_a,
                &raw,
            )
            .expect("valid SE attestation must pass");

        // R1-01 regression: replaying valid SE blob from payload A onto payload B must fail!
        assert!(matches!(
            verifier.verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_b,
                &ed_sig_b,
                &raw,
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // Same payload hash but different Ed25519 signature must also fail!
        assert!(matches!(
            verifier.verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_b,
                &raw,
            ),
            Err(PresignError::AttestationPolicyViolation(_))
        ));

        // Wrong tier rejected
        assert!(verifier
            .verify_attestation(
                AttestationTier::HwTpm2,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_a,
                &raw,
            )
            .is_err());

        // Extractable=true rejected
        let mut extr_blob = blob.clone();
        extr_blob.extractable = true;
        assert!(verifier
            .verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_a,
                &serde_json::to_vec(&extr_blob).unwrap(),
            )
            .is_err());

        // Wrong token_id rejected
        let mut bad_tok = blob.clone();
        bad_tok.token_id = "com.example.software".to_string();
        assert!(verifier
            .verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_a,
                &serde_json::to_vec(&bad_tok).unwrap(),
            )
            .is_err());

        // Different Ed25519 public key rejected
        let other_ed = [0x88u8; 32];
        assert!(verifier
            .verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &other_ed,
                &payload_sha_a,
                &ed_sig_a,
                &raw,
            )
            .is_err());

        // Unpinned SE key (valid signature by attacker P-256 key) rejected
        let mut seed2 = [0u8; 32];
        seed2[0] = 0x99;
        seed2[31] = 0x11;
        let attacker_sk = P256SigningKey::from_bytes(&seed2.into()).unwrap();
        let (_attacker_pinned, attacker_blob) = make_test_se_blob(
            &attacker_sk,
            "mac-mini-se-1",
            &ed_pub,
            &payload_sha_a,
            &ed_sig_a,
        );
        assert!(verifier
            .verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_a,
                &serde_json::to_vec(&attacker_blob).unwrap(),
            )
            .is_err());

        // High-S malleable twin (r, n - s) MUST be rejected fail-closed even though raw ECDSA verifies it
        let low_der = decode_hex_bounded(
            &blob.se_signature_der_hex,
            "se_signature_der_hex",
            MAX_SE_DER_SIG_BYTES,
        )
        .unwrap();
        let low_sig = P256Signature::from_der(&low_der).unwrap();
        let (r_scalar, s_scalar) = low_sig.split_scalars();
        let high_s_sig = P256Signature::from_scalars(r_scalar, -s_scalar).unwrap();
        assert_ne!(high_s_sig, low_sig);
        assert_eq!(high_s_sig.normalize_s(), low_sig);
        let mut high_s_blob = blob.clone();
        high_s_blob.se_signature_der_hex = encode_hex(high_s_sig.to_der().as_bytes());
        let high_s_err = verifier
            .verify_attestation(
                AttestationTier::HwSecureEnclave,
                "mac-mini-se-1",
                &ed_pub,
                &payload_sha_a,
                &ed_sig_a,
                &serde_json::to_vec(&high_s_blob).unwrap(),
            )
            .unwrap_err();
        assert!(
            high_s_err.to_string().contains("high-S"),
            "expected high-S rejection, got: {high_s_err}"
        );
    }
}
