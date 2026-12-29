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
#[cfg(target_os = "linux")]
const O_NOFOLLOW_FLAG: i32 = libc::O_NOFOLLOW;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(target_os = "macos")]
const O_NONBLOCK_FLAG: i32 = 0x0004;
#[cfg(target_os = "linux")]
const O_NONBLOCK_FLAG: i32 = libc::O_NONBLOCK;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const O_NONBLOCK_FLAG: i32 = 0;

pub const TRUST_BUNDLE_SCHEMA_V1: &str = "veil-presign.trust-bundle.v1";
pub const TRUST_BUNDLE_SCHEMA_V2: &str = "veil-presign.trust-bundle.v2";
pub const TRUST_BUNDLE_DOMAIN_V1: &[u8] = b"VEIL_PRESIGN_TRUST_BUNDLE_V1\0";
pub const TRUST_BUNDLE_DOMAIN_V2: &[u8] = b"VEIL_PRESIGN_TRUST_BUNDLE_V2\0";
pub const MAX_TRUST_BUNDLE_BYTES: u64 = 1024 * 1024;
pub const MAX_PURPOSE_SCOPE_LEN: usize = 64;
pub const MAX_PURPOSE_SCOPES_PER_KEY: usize = 32;

/// Validate a single key purpose scope identifier (strict ASCII `[a-z0-9._-]`, 1..=64 bytes,
/// rejecting wildcards `*`/`?` and reserved blanket name `all`).
pub fn validate_purpose_scope(scope: &str) -> Result<(), PresignError> {
    if scope.is_empty() || scope.len() > MAX_PURPOSE_SCOPE_LEN {
        return Err(PresignError::InvalidField(format!(
            "purpose_scope must be 1..={MAX_PURPOSE_SCOPE_LEN} bytes"
        )));
    }
    if scope == "all" {
        return Err(PresignError::InvalidField(
            "purpose_scope must not be wildcard/blanket 'all'".to_owned(),
        ));
    }
    if !scope
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(PresignError::InvalidField(format!(
            "purpose_scope '{scope}' contains disallowed characters (allowed: [a-z0-9._-], no wildcards)"
        )));
    }
    Ok(())
}

/// Validate, sort, and deduplicate a list of purpose scopes into canonical order.
pub fn normalize_purpose_scopes(scopes: &[String]) -> Result<Vec<String>, PresignError> {
    let mut normalized = Vec::with_capacity(scopes.len());
    for s in scopes {
        validate_purpose_scope(s)?;
        normalized.push(s.clone());
    }
    normalized.sort();
    normalized.dedup();
    if normalized.len() > MAX_PURPOSE_SCOPES_PER_KEY {
        return Err(PresignError::InvalidField(format!(
            "purpose_scopes count exceeds maximum of {MAX_PURPOSE_SCOPES_PER_KEY}"
        )));
    }
    Ok(normalized)
}

/// Fail-closed check that `purpose_scopes` are all valid, bounded, strictly sorted, and deduplicated.
pub fn validate_canonical_purpose_scopes(scopes: &[String]) -> Result<(), PresignError> {
    if scopes.len() > MAX_PURPOSE_SCOPES_PER_KEY {
        return Err(PresignError::InvalidField(format!(
            "purpose_scopes count exceeds maximum of {MAX_PURPOSE_SCOPES_PER_KEY}"
        )));
    }
    let mut prev: Option<&str> = None;
    for s in scopes {
        validate_purpose_scope(s)?;
        if let Some(p) = prev {
            if s.as_str() <= p {
                return Err(PresignError::InvalidField(
                    "purpose_scopes must be strictly sorted and deduplicated".to_owned(),
                ));
            }
        }
        prev = Some(s.as_str());
    }
    Ok(())
}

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
}

impl ManagedDeviceKey {
    pub fn effective_expiry_unix(&self) -> u64 {
        match self.grace_until_unix {
            Some(grace) => self.not_after_unix.min(grace),
            None => self.not_after_unix,
        }
    }

    pub fn allows_purpose_scope(&self, required_scope: &str) -> bool {
        !self.purpose_scopes.is_empty() && self.purpose_scopes.iter().any(|s| s == required_scope)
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

/// Length-prefixed deterministic canonical signing bytes for `KeyTrustBundleV1` (schema v1 and v2).
///
/// - Schema v1 (`veil-presign.trust-bundle.v1`): forbids non-empty `purpose_scopes` and emits the
///   exact historical v1 byte layout for 100% backward compatibility with existing v1 signatures.
/// - Schema v2 (`veil-presign.trust-bundle.v2`): uses distinct domain `TRUST_BUNDLE_DOMAIN_V2` and
///   unconditionally commits each active key's sorted/deduplicated `purpose_scopes`, preventing
///   scope-stripping and v2-to-v1 downgrade attacks.
pub fn canonical_trust_bundle_bytes(bundle: &KeyTrustBundleV1) -> Result<Vec<u8>, PresignError> {
    let is_v2 = match bundle.schema_version.as_str() {
        TRUST_BUNDLE_SCHEMA_V1 => false,
        TRUST_BUNDLE_SCHEMA_V2 => true,
        other => {
            return Err(PresignError::InvalidField(format!(
                "unsupported trust bundle schema_version: {other}"
            )));
        }
    };
    validate_key_id(&bundle.authority_key_id)?;
    if bundle.bundle_epoch == 0 {
        return Err(PresignError::InvalidField(
            "bundle_epoch must be >= 1".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(if is_v2 {
        TRUST_BUNDLE_DOMAIN_V2
    } else {
        TRUST_BUNDLE_DOMAIN_V1
    });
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
        if is_v2 {
            validate_canonical_purpose_scopes(&k.purpose_scopes)?;
        } else if !k.purpose_scopes.is_empty() {
            return Err(PresignError::InvalidField(format!(
                "schema {TRUST_BUNDLE_SCHEMA_V1} forbids non-empty purpose_scopes on key_id={}; use {TRUST_BUNDLE_SCHEMA_V2}",
                k.key_id
            )));
        }
        let pk_bytes = decode_hex_fixed::<32>(&k.public_key_hex, "public_key_hex")?;
        push_len_prefixed(&mut out, k.key_id.as_bytes())?;
        push_len_prefixed(&mut out, k.device_id.as_bytes())?;
        out.extend_from_slice(&pk_bytes);
        out.extend_from_slice(&k.not_before_unix.to_be_bytes());
        out.extend_from_slice(&k.not_after_unix.to_be_bytes());
        push_opt_u64(&mut out, k.grace_until_unix);
        push_opt_str(&mut out, k.rotated_from_key_id.as_deref())?;
        if is_v2 {
            let scope_len = u32::try_from(k.purpose_scopes.len()).map_err(|_| {
                PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned())
            })?;
            out.extend_from_slice(&scope_len.to_be_bytes());
            for scope in &k.purpose_scopes {
                push_len_prefixed(&mut out, scope.as_bytes())?;
            }
        }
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
    let is_v2 = match bundle.schema_version.as_str() {
        TRUST_BUNDLE_SCHEMA_V1 => false,
        TRUST_BUNDLE_SCHEMA_V2 => true,
        other => {
            return Err(PresignError::InvalidField(format!(
                "unsupported trust bundle schema_version: {other}"
            )));
        }
    };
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
        if is_v2 {
            validate_canonical_purpose_scopes(&k.purpose_scopes)?;
        } else if !k.purpose_scopes.is_empty() {
            return Err(PresignError::InvalidField(format!(
                "schema {TRUST_BUNDLE_SCHEMA_V1} forbids non-empty purpose_scopes on key_id={}",
                k.key_id
            )));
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

/// Create and sign an initial trust bundle (`bundle_epoch = 1`).
/// Emits `TRUST_BUNDLE_SCHEMA_V2` whenever any key specifies non-empty `purpose_scopes`,
/// and `TRUST_BUNDLE_SCHEMA_V1` otherwise for 100% backward compatibility.
pub fn init_trust_bundle(
    authority_key_id: &str,
    authority_sk: &SigningKey,
    mut initial_keys: Vec<ManagedDeviceKey>,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    validate_key_id(authority_key_id)?;
    for k in &mut initial_keys {
        k.purpose_scopes = normalize_purpose_scopes(&k.purpose_scopes)?;
    }
    let schema_version = if initial_keys.iter().any(|k| !k.purpose_scopes.is_empty()) {
        TRUST_BUNDLE_SCHEMA_V2
    } else {
        TRUST_BUNDLE_SCHEMA_V1
    };
    let mut bundle = KeyTrustBundleV1 {
        schema_version: schema_version.to_owned(),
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
    new_key.purpose_scopes = normalize_purpose_scopes(&new_key.purpose_scopes)?;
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

    let schema_version = if prev.schema_version == TRUST_BUNDLE_SCHEMA_V2
        || active_keys.iter().any(|k| !k.purpose_scopes.is_empty())
    {
        TRUST_BUNDLE_SCHEMA_V2
    } else {
        TRUST_BUNDLE_SCHEMA_V1
    };

    let mut next = KeyTrustBundleV1 {
        schema_version: schema_version.to_owned(),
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

    let schema_version = if prev.schema_version == TRUST_BUNDLE_SCHEMA_V2
        || remaining.iter().any(|k| !k.purpose_scopes.is_empty())
    {
        TRUST_BUNDLE_SCHEMA_V2
    } else {
        TRUST_BUNDLE_SCHEMA_V1
    };

    let mut next = KeyTrustBundleV1 {
        schema_version: schema_version.to_owned(),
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

/// Verify a `PreSignEnvelope` against a root-signed `KeyTrustBundleV1` (v1 or v2), enforcing:
/// 1. Root authority Ed25519 signature, bundle invariants & monotonic bundle epoch
/// 2. Offline device sync-freshness & clock-rollback Fail-Closed gate (`R1-06`)
/// 3. Immediate rejection of revoked keys or revoked devices (`R1-05`)
/// 4. Overlapping grace-period window enforcement for rotated keys
/// 5. Fail-closed rejection of scoped v2 keys (`!purpose_scopes.is_empty()`), which require
///    explicit scope verification via `verify_envelope_with_trust_bundle_scoped`
pub fn verify_envelope_with_trust_bundle(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
    envelope: &PreSignEnvelope,
    subject_sha256: &[u8; 32],
    base_options: &VerifyOptions,
    offline_sync: Option<&OfflineSyncPolicy>,
) -> Result<VerifyReport, PresignError> {
    verify_envelope_with_trust_bundle_scoped(
        bundle,
        authority_keys,
        min_bundle_epoch,
        envelope,
        subject_sha256,
        base_options,
        offline_sync,
        None,
    )
}

/// Verify a `PreSignEnvelope` against a root-signed `KeyTrustBundleV1` (v1 or v2) with
/// fail-closed `required_purpose_scope` enforcement:
/// - When `required_purpose_scope` is `Some(req)`:
///   - `req` itself is validated against strict ASCII `[a-z0-9._-]` (no wildcards).
///   - If the matched key has empty `purpose_scopes` (legacy unscoped key), admission is rejected.
///   - If `req` is not present in the matched key's `purpose_scopes`, admission is rejected.
/// - When `required_purpose_scope` is `None`:
///   - If the matched key has non-empty `purpose_scopes` (v2 scoped key), admission fails closed.
///   - Only legacy unscoped keys (`purpose_scopes.is_empty()`) are accepted without a scope.
#[allow(clippy::too_many_arguments)]
pub fn verify_envelope_with_trust_bundle_scoped(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
    envelope: &PreSignEnvelope,
    subject_sha256: &[u8; 32],
    base_options: &VerifyOptions,
    offline_sync: Option<&OfflineSyncPolicy>,
    required_purpose_scope: Option<&str>,
) -> Result<VerifyReport, PresignError> {
    if let Some(req_scope) = required_purpose_scope {
        validate_purpose_scope(req_scope)?;
    }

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

    match required_purpose_scope {
        Some(req_scope) => {
            if managed.purpose_scopes.is_empty() {
                return Err(PresignError::InvalidField(format!(
                    "purpose_scope_denied: key_id={} is unscoped and cannot satisfy required_purpose_scope={req_scope}",
                    managed.key_id
                )));
            }
            if !managed.allows_purpose_scope(req_scope) {
                return Err(PresignError::InvalidField(format!(
                    "purpose_scope_denied: key_id={} scopes={:?} does not include required_purpose_scope={req_scope}",
                    managed.key_id, managed.purpose_scopes
                )));
            }
        }
        None => {
            if !managed.purpose_scopes.is_empty() {
                return Err(PresignError::InvalidField(format!(
                    "purpose_scope_required: key_id={} has purpose_scopes={:?} and key requires explicit purpose_scope verification",
                    managed.key_id, managed.purpose_scopes
                )));
            }
        }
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

/// Atomically persist bytes to a regular non-symlink target using a CSPRNG sibling temp file,
/// `create_new(true)`, `O_NOFOLLOW`, explicit Unix mode (`0o600`/`0o644`), parent/target
/// non-symlink checks, `sync_all`, and `fs::rename`.
pub fn write_atomic_regular_file(
    path: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), PresignError> {
    #[cfg(not(unix))]
    let _ = unix_mode;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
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
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PresignError::UnsafeTarget(format!(
                "refusing to overwrite symlink or non-regular file: {}",
                path.display()
            )));
        }
    }
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        PresignError::UnsafeTarget(format!(
            "target path has no valid file name: {}",
            path.display()
        ))
    })?;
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
    opts.mode(unix_mode).custom_flags(O_NOFOLLOW_FLAG);
    let mut f = opts.open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        if (unix_mode & 0o077) == 0 {
            f.set_permissions(fs::Permissions::from_mode(unix_mode))?;
        }
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Atomically persist a trust bundle using CSPRNG sibling temp file + `create_new` + `O_NOFOLLOW` + `0600` (R1-11).
pub fn save_trust_bundle_file(path: &Path, bundle: &KeyTrustBundleV1) -> Result<(), PresignError> {
    let mut bytes = serde_json::to_vec_pretty(bundle)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o600)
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
                    purpose_scopes: vec![],
                },
                ManagedDeviceKey {
                    key_id: pi_k1.key_id.clone(),
                    device_id: "pi-node".to_owned(),
                    public_key_hex: encode_hex(pi_k1.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: vec![],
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
                purpose_scopes: vec![],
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
                purpose_scopes: vec![],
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
                purpose_scopes: vec![],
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
                purpose_scopes: vec![],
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
                purpose_scopes: vec![],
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

    #[test]
    fn purpose_scope_validation_rejects_wildcards_uppercase_and_unsorted() {
        for valid in [
            "backup",
            "log_ship",
            "admin",
            "proxy_mesh",
            "exec_admission",
            "a.b-c_0",
        ] {
            assert!(
                validate_purpose_scope(valid).is_ok(),
                "should allow {valid}"
            );
        }
        for invalid in [
            "",
            "*",
            "?",
            "backup*",
            "admin?",
            "all",
            "Admin",
            "backup admin",
            "backup/admin",
            "backup:admin",
            &"a".repeat(65),
        ] {
            assert!(
                validate_purpose_scope(invalid).is_err(),
                "must reject {invalid}"
            );
        }

        let norm = normalize_purpose_scopes(&[
            "proxy_mesh".to_owned(),
            "backup".to_owned(),
            "backup".to_owned(),
            "admin".to_owned(),
        ])
        .unwrap();
        assert_eq!(norm, vec!["admin", "backup", "proxy_mesh"]);
        assert!(validate_canonical_purpose_scopes(&norm).is_ok());

        // Unsorted and duplicate canonical slices must be rejected.
        assert!(
            validate_canonical_purpose_scopes(&["backup".to_owned(), "admin".to_owned()]).is_err()
        );
        assert!(
            validate_canonical_purpose_scopes(&["backup".to_owned(), "backup".to_owned()]).is_err()
        );
    }

    #[test]
    fn v1_backward_compat_exact_canonical_bytes_and_legacy_json_deserialization() {
        let now = 1_800_000_000u64;
        let root = generate_keypair("root-auth").unwrap();
        let dev = generate_keypair("dev-k1").unwrap();
        let authorities = vec![make_trusted_authority(&root)];

        let b1 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: dev.key_id.clone(),
                device_id: "node-1".to_owned(),
                public_key_hex: encode_hex(dev.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();

        assert_eq!(b1.schema_version, TRUST_BUNDLE_SCHEMA_V1);

        // Serialized JSON must omit `purpose_scopes` when empty (100% v1 wire compatibility).
        let json = serde_json::to_string(&b1).unwrap();
        assert!(
            !json.contains("purpose_scopes"),
            "empty purpose_scopes must be omitted from v1 JSON: {json}"
        );

        // Deserializing legacy v1 JSON without `purpose_scopes` verifies identically.
        let reloaded: KeyTrustBundleV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded, b1);
        verify_trust_bundle(&reloaded, &authorities, 1).unwrap();

        // Exact v1 canonical bytes check: starts with TRUST_BUNDLE_DOMAIN_V1 and contains no trailing scope fields.
        let canonical = canonical_trust_bundle_bytes(&reloaded).unwrap();
        assert!(canonical.starts_with(TRUST_BUNDLE_DOMAIN_V1));
        let mut expected = Vec::new();
        expected.extend_from_slice(TRUST_BUNDLE_DOMAIN_V1);
        push_len_prefixed(&mut expected, TRUST_BUNDLE_SCHEMA_V1.as_bytes()).unwrap();
        push_len_prefixed(&mut expected, root.key_id.as_bytes()).unwrap();
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&now.to_be_bytes());
        expected.extend_from_slice(&1u32.to_be_bytes());
        push_len_prefixed(&mut expected, dev.key_id.as_bytes()).unwrap();
        push_len_prefixed(&mut expected, b"node-1").unwrap();
        expected.extend_from_slice(dev.verifying_key.as_bytes());
        expected.extend_from_slice(&(now - 60).to_be_bytes());
        expected.extend_from_slice(&(now + 86_400).to_be_bytes());
        expected.push(0); // grace_until_unix: None
        expected.push(0); // rotated_from_key_id: None
        expected.extend_from_slice(&0u32.to_be_bytes()); // revocations: 0
        assert_eq!(canonical, expected);

        // Legacy unscoped v1 key passes unscoped verify, MUST fail closed when a scope is required.
        let subject = sha256_bytes(b"backup-archive");
        let env = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: dev.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &dev.signing_key,
        )
        .unwrap();
        let opts = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 10,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b1,
            &authorities,
            1,
            &env,
            &subject,
            &opts,
            None
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b1,
            &authorities,
            1,
            &env,
            &subject,
            &opts,
            None,
            Some("backup"),
        )
        .is_err());
    }

    #[test]
    fn purpose_scope_isolation_and_downgrade_stripping_attacks_rejected() {
        let now = 1_800_000_000u64;
        let root = generate_keypair("root-auth").unwrap();
        let backup_kp = generate_keypair("k-backup").unwrap();
        let admin_kp = generate_keypair("k-admin").unwrap();
        let backup_kp2 = generate_keypair("k-backup-v2").unwrap();
        let authorities = vec![make_trusted_authority(&root)];

        let b_v2 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![
                ManagedDeviceKey {
                    key_id: backup_kp.key_id.clone(),
                    device_id: "storage-node".to_owned(),
                    public_key_hex: encode_hex(backup_kp.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    // Unsorted + duplicate input is normalized canonically on init.
                    purpose_scopes: vec![
                        "log_ship".to_owned(),
                        "backup".to_owned(),
                        "backup".to_owned(),
                    ],
                },
                ManagedDeviceKey {
                    key_id: admin_kp.key_id.clone(),
                    device_id: "control-node".to_owned(),
                    public_key_hex: encode_hex(admin_kp.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: vec!["admin".to_owned()],
                },
            ],
            now,
        )
        .unwrap();

        assert_eq!(b_v2.schema_version, TRUST_BUNDLE_SCHEMA_V2);
        assert_eq!(
            b_v2.active_keys[0].purpose_scopes,
            vec!["backup", "log_ship"]
        );
        verify_trust_bundle(&b_v2, &authorities, 1).unwrap();

        let subject = sha256_bytes(b"op-payload");
        let env_backup = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: backup_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &backup_kp.signing_key,
        )
        .unwrap();
        let env_admin = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: admin_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &admin_kp.signing_key,
        )
        .unwrap();
        let opts = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 10,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };

        // Scope isolation: backup key allowed for backup & log_ship, rejected for admin.
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_backup,
            &subject,
            &opts,
            None,
            Some("backup")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_backup,
            &subject,
            &opts,
            None,
            Some("log_ship")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_backup,
            &subject,
            &opts,
            None,
            Some("admin")
        )
        .is_err());

        // Admin key allowed for admin, rejected for backup or wildcard.
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_admin,
            &subject,
            &opts,
            None,
            Some("admin")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_admin,
            &subject,
            &opts,
            None,
            Some("backup")
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_admin,
            &subject,
            &opts,
            None,
            Some("*")
        )
        .is_err());

        // Attack 1: Strip purpose_scopes while keeping v2 -> signature MUST fail.
        let mut stripped_v2 = b_v2.clone();
        stripped_v2.active_keys[0].purpose_scopes.clear();
        assert!(matches!(
            verify_trust_bundle(&stripped_v2, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Attack 2: Strip purpose_scopes AND downgrade schema_version v2 -> v1 -> signature MUST fail.
        let mut downgraded_v1 = b_v2.clone();
        downgraded_v1.schema_version = TRUST_BUNDLE_SCHEMA_V1.to_owned();
        for k in &mut downgraded_v1.active_keys {
            k.purpose_scopes.clear();
        }
        assert!(matches!(
            verify_trust_bundle(&downgraded_v1, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Attack 3: Expand backup key's scopes to include admin -> signature MUST fail.
        let mut escalated = b_v2.clone();
        escalated.active_keys[0].purpose_scopes = vec![
            "admin".to_owned(),
            "backup".to_owned(),
            "log_ship".to_owned(),
        ];
        assert!(matches!(
            verify_trust_bundle(&escalated, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Attack 4: Inject scopes into a v1 bundle without upgrading schema -> invariant MUST fail.
        let mut bad_v1 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: backup_kp.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(backup_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();
        bad_v1.active_keys[0].purpose_scopes = vec!["backup".to_owned()];
        assert!(verify_trust_bundle(&bad_v1, &authorities, 1).is_err());

        // Attack 5: Upgrade v1 bundle schema_version to v2 without re-signing -> signature MUST fail.
        let mut forged_upgrade = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: backup_kp.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(backup_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();
        forged_upgrade.schema_version = TRUST_BUNDLE_SCHEMA_V2.to_owned();
        assert!(matches!(
            verify_trust_bundle(&forged_upgrade, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Rotation preserves v2 schema and enforces new scopes cleanly.
        let b_rot = rotate_device_key(
            &b_v2,
            &root.key_id,
            &root.signing_key,
            ManagedDeviceKey {
                key_id: backup_kp2.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(backup_kp2.verifying_key.as_bytes()),
                not_before_unix: now + 5,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec!["exec_admission".to_owned()],
            },
            300,
            now + 5,
        )
        .unwrap();
        assert_eq!(b_rot.schema_version, TRUST_BUNDLE_SCHEMA_V2);
        let env_rot = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 2,
                issued_at_unix: now + 5,
                expires_at_unix: now + 3605,
                signer_key_id: backup_kp2.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &backup_kp2.signing_key,
        )
        .unwrap();
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_rot,
            &authorities,
            2,
            &env_rot,
            &subject,
            &opts,
            None,
            Some("exec_admission")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_rot,
            &authorities,
            2,
            &env_rot,
            &subject,
            &opts,
            None,
            Some("backup")
        )
        .is_err());
    }

    #[test]
    fn scoped_v2_key_fails_closed_when_required_purpose_scope_is_none() {
        let now = 1_800_000_000u64;
        let root = generate_keypair("root-auth").unwrap();
        let scoped_kp = generate_keypair("k-backup-only").unwrap();
        let legacy_kp = generate_keypair("k-legacy-v1").unwrap();
        let authorities = vec![make_trusted_authority(&root)];

        let b_v2 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: scoped_kp.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(scoped_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec!["backup".to_owned()],
            }],
            now,
        )
        .unwrap();
        assert_eq!(b_v2.schema_version, TRUST_BUNDLE_SCHEMA_V2);

        let b_v1 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: legacy_kp.key_id.clone(),
                device_id: "legacy-node".to_owned(),
                public_key_hex: encode_hex(legacy_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();
        assert_eq!(b_v1.schema_version, TRUST_BUNDLE_SCHEMA_V1);

        let subject = sha256_bytes(b"backup-payload-r1-01");
        let env_scoped = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: scoped_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &scoped_kp.signing_key,
        )
        .unwrap();
        let env_legacy = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: legacy_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &legacy_kp.signing_key,
        )
        .unwrap();
        let opts = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 10,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };

        // R1-01: Calling verify_envelope_with_trust_bundle (required_purpose_scope = None)
        // MUST reject an envelope signed by a v2 scoped key.
        let err = verify_envelope_with_trust_bundle(
            &b_v2,
            &authorities,
            1,
            &env_scoped,
            &subject,
            &opts,
            None,
        )
        .unwrap_err();
        match err {
            PresignError::InvalidField(msg) => {
                assert!(
                    msg.contains("requires explicit purpose_scope verification"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected InvalidField for omitted purpose_scope, got {other:?}"),
        }

        // Direct scoped call with None also fails closed; explicit matching scope passes.
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_scoped,
            &subject,
            &opts,
            None,
            None,
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_scoped,
            &subject,
            &opts,
            None,
            Some("backup"),
        )
        .is_ok());

        // Legacy unscoped v1 key still passes when required_purpose_scope is None,
        // and still fails closed when required_purpose_scope is Some(_).
        assert!(verify_envelope_with_trust_bundle(
            &b_v1,
            &authorities,
            1,
            &env_legacy,
            &subject,
            &opts,
            None,
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v1,
            &authorities,
            1,
            &env_legacy,
            &subject,
            &opts,
            None,
            Some("backup"),
        )
        .is_err());
    }
}
