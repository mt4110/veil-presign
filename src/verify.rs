use crate::canonical::{
    canonical_signing_bytes, ct_eq_32, decode_hex_fixed, validate_key_id, validate_layers,
};
use crate::types::{
    HostBinding, HostContext, PreSignEnvelope, PresignError, VerifyOptions, VerifyReport,
    SCHEMA_VERSION_V1,
};
use ed25519_dalek::Signature;

/// Pure fail-closed check of schema version, temporal validity window, and monotonic epoch floor.
pub fn verify_temporal_and_epoch(
    schema_version: u32,
    monotonic_epoch: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    now_unix: u64,
    min_monotonic_epoch: u64,
) -> Result<(), PresignError> {
    if schema_version != SCHEMA_VERSION_V1 {
        return Err(PresignError::UnsupportedSchemaVersion {
            expected: SCHEMA_VERSION_V1,
            actual: schema_version,
        });
    }
    if monotonic_epoch == 0 {
        return Err(PresignError::InvalidField(
            "monotonic_epoch must be >= 1".to_string(),
        ));
    }
    if monotonic_epoch < min_monotonic_epoch {
        return Err(PresignError::MonotonicEpochRollback {
            actual: monotonic_epoch,
            required_min: min_monotonic_epoch,
        });
    }
    if expires_at_unix <= issued_at_unix {
        return Err(PresignError::InvalidTemporalWindow {
            issued_at_unix,
            expires_at_unix,
        });
    }
    if now_unix < issued_at_unix {
        return Err(PresignError::NotYetValid {
            now_unix,
            issued_at_unix,
        });
    }
    if now_unix >= expires_at_unix {
        return Err(PresignError::Expired {
            now_unix,
            expires_at_unix,
        });
    }
    Ok(())
}

/// Pure fail-closed host binding check. Every bound field in the envelope MUST match the
/// verifier-supplied `HostContext`; missing host context when a binding is present fails closed.
pub fn verify_host_binding(
    binding: Option<&HostBinding>,
    actual: Option<&HostContext>,
) -> Result<(), PresignError> {
    let Some(bound) = binding else {
        return Ok(());
    };
    if bound.is_empty() {
        return Ok(());
    }
    let ctx = actual.ok_or(PresignError::HostBindingMismatch {
        field: "host_context",
    })?;
    if let Some(expected_os) = &bound.os {
        if ctx.os.as_deref() != Some(expected_os.as_str()) {
            return Err(PresignError::HostBindingMismatch { field: "os" });
        }
    }
    if let Some(expected_arch) = &bound.arch {
        if ctx.arch.as_deref() != Some(expected_arch.as_str()) {
            return Err(PresignError::HostBindingMismatch { field: "arch" });
        }
    }
    if let Some(expected_wl) = &bound.workload_id {
        if ctx.workload_id.as_deref() != Some(expected_wl.as_str()) {
            return Err(PresignError::HostBindingMismatch {
                field: "workload_id",
            });
        }
    }
    if let Some(expected_dev) = bound.linux_dev {
        if ctx.linux_dev != Some(expected_dev) {
            return Err(PresignError::HostBindingMismatch { field: "linux_dev" });
        }
    }
    if let Some(expected_ino) = bound.linux_ino {
        if ctx.linux_ino != Some(expected_ino) {
            return Err(PresignError::HostBindingMismatch { field: "linux_ino" });
        }
    }
    Ok(())
}

/// Fail-closed verification of a `PreSignEnvelope` against a computed subject SHA-256 digest
/// and verifier policy options. Uses `ed25519_dalek::VerifyingKey::verify_strict`.
pub fn verify_envelope(
    envelope: &PreSignEnvelope,
    subject_sha256: &[u8; 32],
    options: &VerifyOptions,
) -> Result<VerifyReport, PresignError> {
    verify_temporal_and_epoch(
        envelope.schema_version,
        envelope.monotonic_epoch,
        envelope.issued_at_unix,
        envelope.expires_at_unix,
        options.now_unix,
        options.min_monotonic_epoch,
    )?;
    validate_key_id(&envelope.signer_key_id)?;
    validate_layers(&envelope.target_layers)?;

    if let Some(expected_kind) = options.expected_subject_kind {
        if envelope.subject_kind != expected_kind {
            return Err(PresignError::SubjectKindMismatch {
                expected: expected_kind,
                actual: envelope.subject_kind,
            });
        }
    }
    if let Some(required_layer) = options.required_layer {
        if !envelope.target_layers.contains(&required_layer) {
            return Err(PresignError::MissingRequiredLayer(required_layer));
        }
    }

    let envelope_digest = decode_hex_fixed::<32>(&envelope.subject_sha256, "subject_sha256")?;
    if !ct_eq_32(&envelope_digest, subject_sha256) {
        return Err(PresignError::SubjectDigestMismatch);
    }

    if let Some(expected_cosign_hex) = &options.expected_cosign_bundle_sha256 {
        let expected_cosign =
            decode_hex_fixed::<32>(expected_cosign_hex, "expected_cosign_bundle_sha256")?;
        let actual_cosign_hex = envelope
            .cosign_bundle_sha256
            .as_deref()
            .ok_or(PresignError::CosignBundleDigestMismatch)?;
        let actual_cosign = decode_hex_fixed::<32>(actual_cosign_hex, "cosign_bundle_sha256")?;
        if !ct_eq_32(&expected_cosign, &actual_cosign) {
            return Err(PresignError::CosignBundleDigestMismatch);
        }
    }

    verify_host_binding(
        envelope.host_binding.as_ref(),
        options.host_context.as_ref(),
    )?;

    let trusted = options
        .trusted_keys
        .iter()
        .find(|k| k.key_id == envelope.signer_key_id)
        .ok_or_else(|| PresignError::UntrustedSigner(envelope.signer_key_id.clone()))?;

    let sig_bytes = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex")?;
    let signature = Signature::from_bytes(&sig_bytes);
    let canonical_msg = canonical_signing_bytes(&envelope.payload())?;
    trusted
        .verifying_key
        .verify_strict(&canonical_msg, &signature)
        .map_err(|_| PresignError::SignatureInvalid)?;

    Ok(VerifyReport {
        verified: true,
        schema_version: envelope.schema_version,
        subject_kind: envelope.subject_kind,
        subject_sha256: envelope.subject_sha256.clone(),
        target_layers: envelope.target_layers.clone(),
        monotonic_epoch: envelope.monotonic_epoch,
        signer_key_id: envelope.signer_key_id.clone(),
        expires_at_unix: envelope.expires_at_unix,
    })
}
