//! Automated device key rotation with overlapping grace periods and cross-device revocation
//! (Kill-Switch) with offline fail-closed sync enforcement (`Lv 44`, `#![forbid(unsafe_code)]`).

use crate::canonical::{decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id};
use crate::types::{PreSignEnvelope, PresignError, TrustedKey, VerifyOptions, VerifyReport};
use crate::verify::verify_envelope;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(target_os = "macos")]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_FLAG: i32 = 0x10000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_NOFOLLOW_FLAG: i32 = 0x20000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(target_os = "macos")]
const O_NONBLOCK_FLAG: i32 = 0x0004;
#[cfg(target_os = "linux")]
const O_NONBLOCK_FLAG: i32 = 0x0800;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const O_NONBLOCK_FLAG: i32 = 0;

pub const TRUST_BUNDLE_SCHEMA_V1: &str = "veil-presign.trust-bundle.v1";
pub const TRUST_BUNDLE_DOMAIN_V1: &[u8] = b"VEIL_PRESIGN_TRUST_BUNDLE_V1\0";
pub const MAX_TRUST_BUNDLE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationScope {
    Key,
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedDeviceKey {
    pub key_id: String,
    pub device_id: String,
    pub public_key_hex: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_until_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_from_key_id: Option<String>,
}

impl ManagedDeviceKey {
    pub fn effective_expiry_unix(&self) -> u64 {
        match self.grace_until_unix {
            Some(grace) => self.not_after_unix.min(grace),
            None => self.not_after_unix,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevocationEntry {
    pub scope: RevocationScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_public_key_hex: Option<String>,
    pub revoked_at_unix: u64,
    pub revocation_epoch: u64,
    pub reason: String,
    pub issuer_authority_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyTrustBundleV1 {
    pub schema_version: String,
    pub authority_key_id: String,
    pub bundle_epoch: u64,
    pub updated_at_unix: u64,
    pub active_keys: Vec<ManagedDeviceKey>,
    pub revocations: Vec<DeviceRevocationEntry>,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSyncPolicy {
    pub max_offline_staleness_secs: Option<u64>,
    pub last_sync_unix: Option<u64>,
    pub last_verified_bundle_epoch: u64,
    pub sync_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundleVerificationReport {
    pub verified: bool,
    pub bundle_epoch: u64,
    pub authority_key_id: String,
    pub bundle_sha256: String,
    pub active_key_count: usize,
    pub revocation_count: usize,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PresignError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| PresignError::InvalidField("field exceeds u32 length".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) -> Result<(), PresignError> {
    match opt {
        Some(s) => {
            buf.push(1);
            push_len_prefixed(buf, s.as_bytes())
        }
        None => {
            buf.push(0);
            Ok(())
        }
    }
}

fn push_opt_u64(buf: &mut Vec<u8>, opt: Option<u64>) {
    match opt {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        None => buf.push(0),
    }
}

/// Length-prefixed deterministic canonical signing bytes for `KeyTrustBundleV1`.
pub fn canonical_trust_bundle_bytes(bundle: &KeyTrustBundleV1) -> Result<Vec<u8>, PresignError> {
    if bundle.schema_version != TRUST_BUNDLE_SCHEMA_V1 {
        return Err(PresignError::InvalidField(format!(
            "unsupported trust bundle schema_version: {}",
            bundle.schema_version
        )));
    }
    validate_key_id(&bundle.authority_key_id)?;
    if bundle.bundle_epoch == 0 {
        return Err(PresignError::InvalidField(
            "bundle_epoch must be >= 1".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(TRUST_BUNDLE_DOMAIN_V1);
    push_len_prefixed(&mut out, bundle.schema_version.as_bytes())?;
    push_len_prefixed(&mut out, bundle.authority_key_id.as_bytes())?;
    out.extend_from_slice(&bundle.bundle_epoch.to_be_bytes());
    out.extend_from_slice(&bundle.updated_at_unix.to_be_bytes());

    let active_len = u32::try_from(bundle.active_keys.len())
        .map_err(|_| PresignError::InvalidField("active_keys count exceeds u32".to_owned()))?;
    out.extend_from_slice(&active_len.to_be_bytes());
    for k in &bundle.active_keys {
        validate_key_id(&k.key_id)?;
        validate_key_id(&k.device_id)?;
        if let Some(prev_id) = &k.rotated_from_key_id {
            validate_key_id(prev_id)?;
        }
        let pk_bytes = decode_hex_fixed::<32>(&k.public_key_hex, "public_key_hex")?;
        push_len_prefixed(&mut out, k.key_id.as_bytes())?;
        push_len_prefixed(&mut out, k.device_id.as_bytes())?;
        out.extend_from_slice(&pk_bytes);
        out.extend_from_slice(&k.not_before_unix.to_be_bytes());
        out.extend_from_slice(&k.not_after_unix.to_be_bytes());
        push_opt_u64(&mut out, k.grace_until_unix);
        push_opt_str(&mut out, k.rotated_from_key_id.as_deref())?;
    }

    let rev_len = u32::try_from(bundle.revocations.len())
        .map_err(|_| PresignError::InvalidField("revocations count exceeds u32".to_owned()))?;
    out.extend_from_slice(&rev_len.to_be_bytes());
    for r in &bundle.revocations {
        out.push(match r.scope {
            RevocationScope::Key => 1,
            RevocationScope::Device => 2,
        });
        if let Some(kid) = &r.key_id {
            validate_key_id(kid)?;
        }
        validate_key_id(&r.device_id)?;
        validate_key_id(&r.issuer_authority_key_id)?;
        push_opt_str(&mut out, r.key_id.as_deref())?;
        push_len_prefixed(&mut out, r.device_id.as_bytes())?;
        if let Some(pk_hex) = &r.revoked_public_key_hex {
            let pk = decode_hex_fixed::<32>(pk_hex, "revoked_public_key_hex")?;
            out.push(1);
            out.extend_from_slice(&pk);
        } else {
            out.push(0);
        }
        out.extend_from_slice(&r.revoked_at_unix.to_be_bytes());
        out.extend_from_slice(&r.revocation_epoch.to_be_bytes());
        push_len_prefixed(&mut out, r.reason.as_bytes())?;
        push_len_prefixed(&mut out, r.issuer_authority_key_id.as_bytes())?;
    }
    Ok(out)
}

fn validate_bundle_invariants(bundle: &KeyTrustBundleV1) -> Result<(), PresignError> {
    let mut seen_key_ids = HashSet::new();
    let mut seen_pubkeys = HashSet::new();
    let mut revoked_key_ids = HashSet::new();
    let mut revoked_devices = HashSet::new();
    let mut revoked_pubkeys = HashSet::new();

    for r in &bundle.revocations {
        match r.scope {
            RevocationScope::Key => {
                let kid = r.key_id.as_deref().ok_or_else(|| {
                    PresignError::InvalidField("Key revocation entry missing key_id".to_owned())
                })?;
                validate_key_id(kid)?;
                revoked_key_ids.insert(kid);
            }
            RevocationScope::Device => {
                validate_key_id(&r.device_id)?;
                revoked_devices.insert(r.device_id.as_str());
                if let Some(kid) = r.key_id.as_deref() {
                    validate_key_id(kid)?;
                    revoked_key_ids.insert(kid);
                }
            }
        }
        if let Some(pk_hex) = r.revoked_public_key_hex.as_deref() {
            let pk = decode_hex_fixed::<32>(pk_hex, "revoked_public_key_hex")?;
            revoked_pubkeys.insert(pk);
        }
    }

    for k in &bundle.active_keys {
        validate_key_id(&k.key_id)?;
        validate_key_id(&k.device_id)?;
        if let Some(prev_id) = &k.rotated_from_key_id {
            validate_key_id(prev_id)?;
        }
        if k.not_after_unix <= k.not_before_unix {
            return Err(PresignError::InvalidTemporalWindow {
                issued_at_unix: k.not_before_unix,
                expires_at_unix: k.not_after_unix,
            });
        }
        if !seen_key_ids.insert(k.key_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "duplicate active key_id in trust bundle: {}",
                k.key_id
            )));
        }
        let pk_bytes = decode_hex_fixed::<32>(&k.public_key_hex, "public_key_hex")?;
        VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| PresignError::InvalidField("invalid Ed25519 public key".to_owned()))?;
        if !seen_pubkeys.insert(pk_bytes) {
            return Err(PresignError::InvalidField(format!(
                "duplicate active public_key_hex in trust bundle under key_id: {}",
                k.key_id
            )));
        }
        if revoked_key_ids.contains(k.key_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "inconsistent trust bundle: revoked key_id {} present in active_keys",
                k.key_id
            )));
        }
        if revoked_devices.contains(k.device_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "inconsistent trust bundle: revoked device {} has active key {}",
                k.device_id, k.key_id
            )));
        }
        if revoked_pubkeys.contains(&pk_bytes) {
            return Err(PresignError::InvalidField(format!(
                "inconsistent trust bundle: revoked public key reused under key_id {}",
                k.key_id
            )));
        }
    }
    Ok(())
}

fn sign_bundle_with_key(
    bundle: &mut KeyTrustBundleV1,
    authority_key_id: &str,
    signing_key: &SigningKey,
) -> Result<(), PresignError> {
    if authority_key_id != bundle.authority_key_id {
        return Err(PresignError::InvalidField(format!(
            "authority key_id {authority_key_id} does not match bundle authority {}",
            bundle.authority_key_id
        )));
    }
    validate_bundle_invariants(bundle)?;
    let canonical = canonical_trust_bundle_bytes(bundle)?;
    let sig = signing_key.sign(&canonical);
    bundle.signature_hex = encode_hex(&sig.to_bytes());
    Ok(())
}

fn verify_prev_signed_by_authority(
    prev: &KeyTrustBundleV1,
    authority_key_id: &str,
    authority_sk: &SigningKey,
) -> Result<(), PresignError> {
    let trusted = [TrustedKey {
        key_id: authority_key_id.to_owned(),
        verifying_key: authority_sk.verifying_key(),
    }];
    verify_trust_bundle(prev, &trusted, 1)?;
    Ok(())
}

/// Create and sign an initial `KeyTrustBundleV1` (`bundle_epoch = 1`).
pub fn init_trust_bundle(
    authority_key_id: &str,
    authority_sk: &SigningKey,
    initial_keys: Vec<ManagedDeviceKey>,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    validate_key_id(authority_key_id)?;
    let mut bundle = KeyTrustBundleV1 {
        schema_version: TRUST_BUNDLE_SCHEMA_V1.to_owned(),
        authority_key_id: authority_key_id.to_owned(),
        bundle_epoch: 1,
        updated_at_unix: now_unix,
        active_keys: initial_keys,
        revocations: Vec::new(),
        signature_hex: String::new(),
    };
    sign_bundle_with_key(&mut bundle, authority_key_id, authority_sk)?;
    Ok(bundle)
}

/// Rotate a device's active signing key with an overlapping grace window so in-flight sessions
/// experience zero disruption while expired/rotated-out keys fail closed once grace elapses.
/// Verifies `prev`'s authority signature first to prevent silent resurrection of revoked keys (R1-05).
pub fn rotate_device_key(
    prev: &KeyTrustBundleV1,
    authority_key_id: &str,
    authority_sk: &SigningKey,
    mut new_key: ManagedDeviceKey,
    grace_secs: u64,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    verify_prev_signed_by_authority(prev, authority_key_id, authority_sk)?;
    validate_key_id(&new_key.key_id)?;
    validate_key_id(&new_key.device_id)?;
    if new_key.not_after_unix <= new_key.not_before_unix {
        return Err(PresignError::InvalidTemporalWindow {
            issued_at_unix: new_key.not_before_unix,
            expires_at_unix: new_key.not_after_unix,
        });
    }
    let pk_bytes = decode_hex_fixed::<32>(&new_key.public_key_hex, "public_key_hex")?;
    VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| PresignError::InvalidField("invalid Ed25519 public key".to_owned()))?;

    // Reject re-registration of revoked key_id, revoked device_id, or revoked public key (R1-05).
    for r in &prev.revocations {
        if r.key_id.as_deref() == Some(new_key.key_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "cannot re-register revoked key_id: {}",
                new_key.key_id
            )));
        }
        if r.scope == RevocationScope::Device && r.device_id == new_key.device_id {
            return Err(PresignError::InvalidField(format!(
                "cannot rotate key for revoked device_id: {}",
                new_key.device_id
            )));
        }
        if let Some(rev_pk) = r.revoked_public_key_hex.as_deref() {
            if let Ok(rev_bytes) = decode_hex_fixed::<32>(rev_pk, "revoked_public_key_hex") {
                if rev_bytes == pk_bytes {
                    return Err(PresignError::InvalidField(
                        "cannot re-register previously revoked public key".to_owned(),
                    ));
                }
            }
        }
    }
    if prev.active_keys.iter().any(|k| k.key_id == new_key.key_id) {
        return Err(PresignError::InvalidField(format!(
            "key_id already exists in active_keys: {}",
            new_key.key_id
        )));
    }
    for existing in &prev.active_keys {
        if let Ok(existing_pk) = decode_hex_fixed::<32>(&existing.public_key_hex, "public_key_hex")
        {
            if existing_pk == pk_bytes {
                return Err(PresignError::InvalidField(format!(
                    "public key already exists in active_keys under key_id: {}",
                    existing.key_id
                )));
            }
        }
    }

    let next_epoch = prev
        .bundle_epoch
        .checked_add(1)
        .ok_or_else(|| PresignError::InvalidField("bundle_epoch overflow".to_owned()))?;
    let grace_deadline = now_unix.saturating_add(grace_secs);

    let mut active_keys = Vec::with_capacity(prev.active_keys.len() + 1);
    let mut previous_id: Option<String> = None;
    for mut existing in prev.active_keys.iter().cloned() {
        if existing.device_id == new_key.device_id {
            if existing.effective_expiry_unix() > now_unix {
                if previous_id.is_none() {
                    previous_id = Some(existing.key_id.clone());
                }
                let bounded_grace = match existing.grace_until_unix {
                    Some(g) => g.min(grace_deadline),
                    None => grace_deadline,
                }
                .min(existing.not_after_unix);
                if grace_secs > 0 && bounded_grace > now_unix {
                    existing.grace_until_unix = Some(bounded_grace);
                    active_keys.push(existing);
                }
            }
        } else {
            active_keys.push(existing);
        }
    }

    if new_key.rotated_from_key_id.is_none() {
        new_key.rotated_from_key_id = previous_id;
    }
    active_keys.push(new_key);

    let mut next = KeyTrustBundleV1 {
        schema_version: TRUST_BUNDLE_SCHEMA_V1.to_owned(),
        authority_key_id: authority_key_id.to_owned(),
        bundle_epoch: next_epoch,
        updated_at_unix: now_unix,
        active_keys,
        revocations: prev.revocations.clone(),
        signature_hex: String::new(),
    };
    sign_bundle_with_key(&mut next, authority_key_id, authority_sk)?;
    Ok(next)
}

/// Immediately revoke a compromised or lost key/device (Kill-Switch, zero grace period).
/// Always verifies `prev`'s authority signature first and records an explicit `RevocationScope::Device`
/// tombstone whenever `target_device_id` is provided (R1-05).
pub fn revoke_device_key(
    prev: &KeyTrustBundleV1,
    authority_key_id: &str,
    authority_sk: &SigningKey,
    target_key_id: Option<&str>,
    target_device_id: Option<&str>,
    reason: &str,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    verify_prev_signed_by_authority(prev, authority_key_id, authority_sk)?;
    if target_key_id.is_none() && target_device_id.is_none() {
        return Err(PresignError::InvalidField(
            "revoke requires target_key_id or target_device_id".to_owned(),
        ));
    }
    if reason.trim().is_empty() || reason.len() > 256 {
        return Err(PresignError::InvalidField(
            "revocation reason must be 1..=256 non-empty chars".to_owned(),
        ));
    }
    if let Some(kid) = target_key_id {
        validate_key_id(kid)?;
    }
    if let Some(did) = target_device_id {
        validate_key_id(did)?;
    }

    let next_epoch = prev
        .bundle_epoch
        .checked_add(1)
        .ok_or_else(|| PresignError::InvalidField("bundle_epoch overflow".to_owned()))?;

    let mut remaining = Vec::new();
    let mut revocations = prev.revocations.clone();

    for k in &prev.active_keys {
        let matches_key = target_key_id.is_some_and(|kid| k.key_id == kid);
        let matches_dev = target_device_id.is_some_and(|did| k.device_id == did);
        if matches_key || matches_dev {
            if !revocations
                .iter()
                .any(|r| r.scope == RevocationScope::Key && r.key_id.as_deref() == Some(&k.key_id))
            {
                revocations.push(DeviceRevocationEntry {
                    scope: RevocationScope::Key,
                    key_id: Some(k.key_id.clone()),
                    device_id: k.device_id.clone(),
                    revoked_public_key_hex: Some(k.public_key_hex.clone()),
                    revoked_at_unix: now_unix,
                    revocation_epoch: next_epoch,
                    reason: reason.to_owned(),
                    issuer_authority_key_id: authority_key_id.to_owned(),
                });
            }
        } else {
            remaining.push(k.clone());
        }
    }

    // Always record an explicit device-wide revocation tombstone when target_device_id is given,
    // and independently record a key-level tombstone when target_key_id is also specified (R2A-09).
    if let Some(did) = target_device_id {
        if !revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == did)
        {
            revocations.push(DeviceRevocationEntry {
                scope: RevocationScope::Device,
                key_id: None,
                device_id: did.to_owned(),
                revoked_public_key_hex: None,
                revoked_at_unix: now_unix,
                revocation_epoch: next_epoch,
                reason: reason.to_owned(),
                issuer_authority_key_id: authority_key_id.to_owned(),
            });
        }
    }
    if let Some(kid) = target_key_id {
        if !revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Key && r.key_id.as_deref() == Some(kid))
        {
            revocations.push(DeviceRevocationEntry {
                scope: RevocationScope::Key,
                key_id: Some(kid.to_owned()),
                device_id: target_device_id.unwrap_or("unknown-device").to_owned(),
                revoked_public_key_hex: None,
                revoked_at_unix: now_unix,
                revocation_epoch: next_epoch,
                reason: reason.to_owned(),
                issuer_authority_key_id: authority_key_id.to_owned(),
            });
        }
    }

    let mut next = KeyTrustBundleV1 {
        schema_version: TRUST_BUNDLE_SCHEMA_V1.to_owned(),
        authority_key_id: authority_key_id.to_owned(),
        bundle_epoch: next_epoch,
        updated_at_unix: now_unix,
        active_keys: remaining,
        revocations,
        signature_hex: String::new(),
    };
    sign_bundle_with_key(&mut next, authority_key_id, authority_sk)?;
    Ok(next)
}

/// Fail-closed cryptographic verification of `KeyTrustBundleV1` against pinned root authority keys.
pub fn verify_trust_bundle(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
) -> Result<TrustBundleVerificationReport, PresignError> {
    if bundle.bundle_epoch < min_bundle_epoch {
        return Err(PresignError::MonotonicEpochRollback {
            actual: bundle.bundle_epoch,
            required_min: min_bundle_epoch,
        });
    }
    validate_bundle_invariants(bundle)?;
    let canonical = canonical_trust_bundle_bytes(bundle)?;
    let authority = authority_keys
        .iter()
        .find(|k| k.key_id == bundle.authority_key_id)
        .ok_or_else(|| PresignError::UntrustedSigner(bundle.authority_key_id.clone()))?;

    let sig_bytes = decode_hex_fixed::<64>(&bundle.signature_hex, "signature_hex")?;
    let sig = Signature::from_bytes(&sig_bytes);
    authority
        .verifying_key
        .verify_strict(&canonical, &sig)
        .map_err(|_| PresignError::SignatureInvalid)?;

    Ok(TrustBundleVerificationReport {
        verified: true,
        bundle_epoch: bundle.bundle_epoch,
        authority_key_id: bundle.authority_key_id.clone(),
        bundle_sha256: encode_hex(&sha256_bytes(&canonical)),
        active_key_count: bundle.active_keys.len(),
        revocation_count: bundle.revocations.len(),
    })
}

/// Verify a `PreSignEnvelope` against a root-signed `KeyTrustBundleV1`, enforcing:
/// 1. Root authority Ed25519 signature, bundle invariants & monotonic bundle epoch
/// 2. Offline device sync-freshness & clock-rollback Fail-Closed gate (`R1-06`)
/// 3. Immediate rejection of revoked keys or revoked devices (`R1-05`)
/// 4. Overlapping grace-period window enforcement for rotated keys
pub fn verify_envelope_with_trust_bundle(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
    envelope: &PreSignEnvelope,
    subject_sha256: &[u8; 32],
    base_options: &VerifyOptions,
    offline_sync: Option<&OfflineSyncPolicy>,
) -> Result<VerifyReport, PresignError> {
    let required_epoch = match offline_sync {
        Some(sync) => min_bundle_epoch.max(sync.last_verified_bundle_epoch),
        None => min_bundle_epoch,
    };
    verify_trust_bundle(bundle, authority_keys, required_epoch)?;

    if base_options.now_unix < bundle.updated_at_unix {
        return Err(PresignError::InvalidField(format!(
            "trust_bundle_clock_rollback_detected: now_unix={} < bundle.updated_at_unix={}",
            base_options.now_unix, bundle.updated_at_unix
        )));
    }

    if let Some(sync) = offline_sync {
        if sync.sync_required {
            return Err(PresignError::InvalidField(
                "offline_sync_required: device must resync trust bundle before admission"
                    .to_owned(),
            ));
        }
        if let Some(last_sync) = sync.last_sync_unix {
            if last_sync == 0 {
                return Err(PresignError::InvalidField(
                    "offline_sync_invalid_last_sync_unix: must be > 0".to_owned(),
                ));
            }
            if last_sync > base_options.now_unix {
                return Err(PresignError::InvalidField(format!(
                    "offline_clock_rollback_detected: last_sync_unix={last_sync} > now_unix={}",
                    base_options.now_unix
                )));
            }
        }
        if let Some(max_stale) = sync.max_offline_staleness_secs {
            let last_sync = sync.last_sync_unix.ok_or_else(|| {
                PresignError::InvalidField(
                    "offline_sync_missing_last_sync_unix (fail-closed)".to_owned(),
                )
            })?;
            let elapsed = base_options.now_unix - last_sync;
            if elapsed > max_stale {
                return Err(PresignError::InvalidField(format!(
                    "offline_trust_bundle_stale: elapsed={elapsed}s > max={max_stale}s (fail-closed until resync)"
                )));
            }
        }
    }

    if let Some(rev) = bundle
        .revocations
        .iter()
        .find(|r| r.key_id.as_deref() == Some(envelope.signer_key_id.as_str()))
    {
        return Err(PresignError::InvalidField(format!(
            "key_revoked: key_id={} device={} epoch={} reason={}",
            envelope.signer_key_id, rev.device_id, rev.revocation_epoch, rev.reason
        )));
    }

    let managed = bundle
        .active_keys
        .iter()
        .find(|k| k.key_id == envelope.signer_key_id)
        .ok_or_else(|| PresignError::UntrustedSigner(envelope.signer_key_id.clone()))?;

    if let Some(dev_rev) = bundle
        .revocations
        .iter()
        .find(|r| r.scope == RevocationScope::Device && r.device_id == managed.device_id)
    {
        return Err(PresignError::InvalidField(format!(
            "device_revoked: device={} epoch={} reason={}",
            dev_rev.device_id, dev_rev.revocation_epoch, dev_rev.reason
        )));
    }

    if base_options.now_unix < managed.not_before_unix {
        return Err(PresignError::NotYetValid {
            now_unix: base_options.now_unix,
            issued_at_unix: managed.not_before_unix,
        });
    }
    let effective_exp = managed.effective_expiry_unix();
    if base_options.now_unix >= effective_exp {
        return Err(PresignError::Expired {
            now_unix: base_options.now_unix,
            expires_at_unix: effective_exp,
        });
    }

    let pk_bytes = decode_hex_fixed::<32>(&managed.public_key_hex, "public_key_hex")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| PresignError::InvalidField("invalid managed public key".to_owned()))?;

    let mut effective_opts = base_options.clone();
    effective_opts.trusted_keys = vec![TrustedKey {
        key_id: managed.key_id.clone(),
        verifying_key: vk,
    }];
    verify_envelope(envelope, subject_sha256, &effective_opts)
}

/// Open a regular non-symlink file with preflight `symlink_metadata`, `O_NOFOLLOW | O_NONBLOCK`,
/// and bounded byte limit so FIFOs and symlinks fail closed without blocking (R1-11, R2A-11).
pub fn read_bounded_regular_string(path: &Path, max_bytes: u64) -> Result<String, PresignError> {
    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "expected regular non-symlink file: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(PresignError::InvalidField(format!(
            "file {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(raw)
}

pub fn load_trust_bundle_file(path: &Path) -> Result<KeyTrustBundleV1, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_TRUST_BUNDLE_BYTES)?;
    Ok(serde_json::from_str(&raw)?)
}

/// Atomically persist a trust bundle using CSPRNG sibling temp file + `create_new` + `O_NOFOLLOW` + `0600` (R1-11).
pub fn save_trust_bundle_file(path: &Path, bundle: &KeyTrustBundleV1) -> Result<(), PresignError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        if let Ok(meta) = fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PresignError::UnsafeTarget(format!(
                    "parent directory must be a non-symlink directory: {}",
                    parent.display()
                )));
            }
        } else {
            fs::create_dir_all(parent)?;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PresignError::UnsafeTarget(format!(
                "refusing to overwrite symlink or non-regular file: {}",
                path.display()
            )));
        }
    }
    let bytes = serde_json::to_vec_pretty(bundle)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("trust-bundle.json");
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|e| PresignError::InvalidKey(format!("CSPRNG failure: {e}")))?;
    let tmp = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        encode_hex(&nonce)
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    let mut f = opts.open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(&bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{generate_keypair, sign_payload, SignRequest};
    use crate::types::{DefenseLayer, SubjectKind};

    fn make_trusted_authority(kp: &crate::sign::KeypairMaterial) -> TrustedKey {
        TrustedKey {
            key_id: kp.key_id.clone(),
            verifying_key: kp.verifying_key,
        }
    }

    #[test]
    fn rotation_grace_window_zero_disruption_and_immediate_cross_device_kill_switch() {
        let now = 1_800_000_000u64;
        let hub_root = generate_keypair("mac-mini-root").unwrap();
        let rogue_root = generate_keypair("rogue-attacker").unwrap();
        let mb_k1 = generate_keypair("macbook-k1").unwrap();
        let mb_k2 = generate_keypair("macbook-k2").unwrap();
        let mb_k3 = generate_keypair("macbook-k3").unwrap();
        let pi_k1 = generate_keypair("pi-node-k1").unwrap();

        let authorities = vec![make_trusted_authority(&hub_root)];

        let b1 = init_trust_bundle(
            &hub_root.key_id,
            &hub_root.signing_key,
            vec![
                ManagedDeviceKey {
                    key_id: mb_k1.key_id.clone(),
                    device_id: "macbook".to_owned(),
                    public_key_hex: encode_hex(mb_k1.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                },
                ManagedDeviceKey {
                    key_id: pi_k1.key_id.clone(),
                    device_id: "pi-node".to_owned(),
                    public_key_hex: encode_hex(pi_k1.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                },
            ],
            now,
        )
        .unwrap();

        let b2 = rotate_device_key(
            &b1,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: mb_k2.key_id.clone(),
                device_id: "macbook".to_owned(),
                public_key_hex: encode_hex(mb_k2.verifying_key.as_bytes()),
                not_before_unix: now,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
            },
            300,
            now + 10,
        )
        .unwrap();
        assert_eq!(b2.bundle_epoch, 2);

        let subject = sha256_bytes(b"policy-payload-v1");
        let env_k1 = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1, DefenseLayer::L6],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: mb_k1.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &mb_k1.signing_key,
        )
        .unwrap();
        let env_k2 = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1, DefenseLayer::L6],
                host_binding: None,
                monotonic_epoch: 2,
                issued_at_unix: now + 10,
                expires_at_unix: now + 3610,
                signer_key_id: mb_k2.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &mb_k2.signing_key,
        )
        .unwrap();

        // Grace window: both old k1 and new k2 succeed (0 disruption).
        let opts_grace = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 100,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k1,
            &subject,
            &opts_grace,
            None
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k2,
            &subject,
            &opts_grace,
            None
        )
        .is_ok());

        // Post-grace: old k1 rejected, new k2 passes.
        let mut opts_post_grace = opts_grace.clone();
        opts_post_grace.now_unix = now + 350;
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k1,
            &subject,
            &opts_post_grace,
            None
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k2,
            &subject,
            &opts_post_grace,
            None
        )
        .is_ok());

        // R1-06: Offline staleness AND clock rollback (`last_sync_unix > now_unix`) both fail closed.
        let stale_sync = OfflineSyncPolicy {
            max_offline_staleness_secs: Some(300),
            last_sync_unix: Some(now),
            last_verified_bundle_epoch: 2,
            sync_required: false,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&stale_sync)
        )
        .is_err());
        let future_clock_sync = OfflineSyncPolicy {
            max_offline_staleness_secs: Some(300),
            last_sync_unix: Some(now + 9999),
            last_verified_bundle_epoch: 2,
            sync_required: false,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&future_clock_sync)
        )
        .is_err());
        let sync_req_only = OfflineSyncPolicy {
            max_offline_staleness_secs: None,
            last_sync_unix: None,
            last_verified_bundle_epoch: 2,
            sync_required: true,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&sync_req_only)
        )
        .is_err());

        // R1-05: Revoke MacBook device -> explicit Device tombstone recorded & re-rotation forbidden.
        let b3 = revoke_device_key(
            &b2,
            &hub_root.key_id,
            &hub_root.signing_key,
            None,
            Some("macbook"),
            "lost_device_killswitch",
            now + 400,
        )
        .unwrap();
        assert_eq!(b3.bundle_epoch, 3);
        assert!(b3
            .revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == "macbook"));

        // Attempting to rotate a new key onto revoked device `macbook` MUST fail closed.
        assert!(rotate_device_key(
            &b3,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: mb_k3.key_id.clone(),
                device_id: "macbook".to_owned(),
                public_key_hex: encode_hex(mb_k3.verifying_key.as_bytes()),
                not_before_unix: now + 410,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
            },
            300,
            now + 410,
        )
        .is_err());

        // Attempting to reuse revoked public key under another device/key_id MUST fail closed.
        assert!(rotate_device_key(
            &b3,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: "reused-pk-key".to_owned(),
                device_id: "pi-node".to_owned(),
                public_key_hex: encode_hex(mb_k2.verifying_key.as_bytes()),
                not_before_unix: now + 410,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
            },
            300,
            now + 410,
        )
        .is_err());

        // Tampering `prev` on disk (dropping revocation entry) MUST be rejected before re-signing.
        let mut tampered_prev = b3.clone();
        tampered_prev.revocations.clear();
        assert!(rotate_device_key(
            &tampered_prev,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: mb_k3.key_id.clone(),
                device_id: "macbook".to_owned(),
                public_key_hex: encode_hex(mb_k3.verifying_key.as_bytes()),
                not_before_unix: now + 410,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
            },
            300,
            now + 410,
        )
        .is_err());

        // Forged revocation with rogue key MUST fail (cannot even verify prev signed by hub_root).
        assert!(revoke_device_key(
            &b2,
            &rogue_root.key_id,
            &rogue_root.signing_key,
            None,
            Some("pi-node"),
            "forged_dos",
            now + 405,
        )
        .is_err());

        // Verify revoked envelope & epoch rollback are rejected.
        let mut opts_revoked = opts_grace.clone();
        opts_revoked.now_unix = now + 410;
        assert!(verify_envelope_with_trust_bundle(
            &b3,
            &authorities,
            3,
            &env_k2,
            &subject,
            &opts_revoked,
            None
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            3,
            &env_k2,
            &subject,
            &opts_revoked,
            None
        )
        .is_err());

        // R2A-08: Clock rollback (`now_unix < bundle.updated_at_unix`) MUST fail closed even without OfflineSyncPolicy.
        let mut opts_rollback = opts_grace.clone();
        opts_rollback.now_unix = b2.updated_at_unix - 1;
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_rollback,
            None
        )
        .is_err());

        // R2A-08: Standalone `last_sync_unix > now_unix` MUST fail closed even if `max_offline_staleness_secs` is None.
        let last_sync_only_rollback = OfflineSyncPolicy {
            max_offline_staleness_secs: None,
            last_sync_unix: Some(opts_post_grace.now_unix + 60),
            last_verified_bundle_epoch: 2,
            sync_required: false,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&last_sync_only_rollback)
        )
        .is_err());

        // R2A-09: Duplicate active public_key_hex under a different key_id MUST be rejected.
        assert!(rotate_device_key(
            &b2,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: "alias-of-pi".to_owned(),
                device_id: "other-device".to_owned(),
                public_key_hex: encode_hex(pi_k1.verifying_key.as_bytes()),
                not_before_unix: now + 20,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
            },
            300,
            now + 20,
        )
        .is_err());

        // R2A-09: Revoking with BOTH target_device_id AND a rotated-out target_key_id MUST record BOTH tombstones.
        let b_dual_rev = revoke_device_key(
            &b2,
            &hub_root.key_id,
            &hub_root.signing_key,
            Some("macbook-retired-k0"),
            Some("macbook"),
            "dual_revocation_test",
            now + 400,
        )
        .unwrap();
        assert!(b_dual_rev
            .revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == "macbook"));
        assert!(b_dual_rev.revocations.iter().any(|r| {
            r.scope == RevocationScope::Key
                && r.key_id.as_deref() == Some("macbook-retired-k0")
                && r.device_id == "macbook"
        }));
    }
}
